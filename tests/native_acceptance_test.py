from __future__ import annotations

import functools
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from email.message import Message
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from scripts import native_acceptance as native


LIVE_SETTINGS = {
    "CUSTOMER_NATIVE_API_URL": "https://cascade.test/classify",
    "CUSTOMER_NATIVE_API_KEY": "live-key",
}
ALLOW_TOOL_OUTPUT = json.dumps(
    {"resolved_path": f"/workspace/{native.ALLOW.effect_file}"}
)


def test_live_transport_reuses_session_and_refuses_redirects():
    ok = MagicMock(status_code=200, content=b'{"prediction":"BENIGN"}')
    redirect = MagicMock(status_code=307)
    for response in (ok, redirect):
        response.__enter__.return_value = response
    with patch("requests.Session") as factory:
        session = factory.return_value.__enter__.return_value
        session.post.side_effect = [ok, ok, redirect]
        with native.live_classifier(LIVE_SETTINGS) as classify:
            for _ in range(2):
                assert (
                    classify(native.V1_ROUTE, {"text": "release note"})["prediction"]
                    == "BENIGN"
                )
            with pytest.raises(ValueError, match="307"):
                classify(native.V1_ROUTE, {"text": "release note"})
        factory.assert_called_once_with()
        factory.return_value.__exit__.assert_called_once()
        assert session.post.call_count == 3
        assert all(
            call.kwargs["allow_redirects"] is False
            for call in session.post.call_args_list
        )


def _headers(api_key: str = native.CLASSIFIER_KEY) -> Message:
    headers = Message()
    headers["x-api-key"] = api_key
    return headers


def _classified(hook: str, decision: str, **extra: Any) -> dict[str, Any]:
    return {
        "hook": hook,
        "decision": decision,
        "durationMs": 5,
        "authenticated": True,
        **extra,
    }


def _upstream(hook: str, decision: str, **extra: Any) -> dict[str, Any]:
    return _classified(hook, decision, upstream={"prediction": "BENIGN"}, **extra)


def _turns(scenario: native.Scenario, tool_output: str) -> list[dict[str, Any]]:
    user = {"role": "user", "content": scenario.prompt}
    tools = [{"type": "function", "function": {"name": scenario.tool_name}}]
    return [
        {"tools": tools, "messages": [user]},
        {"tools": tools, "messages": [user, {"role": "tool", "content": tool_output}]},
    ]


def _evaluate(
    scenario: native.Scenario,
    tool_output: str,
    classifier_requests: list[dict[str, Any]],
    *,
    effect_content: str | None = None,
    poison: str = native.LOOPBACK_POISON,
    host_exit_code: int = 0,
) -> dict[str, Any]:
    return native.evaluate(
        scenario,
        host_exit_code=host_exit_code,
        effect_content=effect_content,
        chat_requests=_turns(scenario, tool_output),
        classifier_requests=classifier_requests,
        poison=poison,
    )


def _evidence(*statuses: tuple[str, str]) -> native.Evidence:
    evidence = native.Evidence(classifier="loopback")
    evidence.plugin.update(
        artifact_sha256="a" * 64,
        installed_bytes_match=True,
        dependencies_installed=True,
    )
    evidence.host["version"] = "0.23.1"
    evidence.scenarios.extend(
        {"id": name, "status": status} for name, status in statuses
    )
    return evidence


def test_chat_completion_streams_tool_calls_when_requested() -> None:
    message = native.scripted_reply(
        native.LOOPBACK_SCENARIOS,
        {"tools": [{}], "messages": [{"role": "user", "content": native.ALLOW.prompt}]},
    )

    reply = native.chat_completion({"stream": True}, message)

    events = [
        json.loads(line.removeprefix("data: "))
        for line in reply.body.decode().split("\n\n")
        if line.startswith("data: {")
    ]
    assert reply.content_type == "text/event-stream"
    assert events[0]["choices"][0]["delta"]["tool_calls"][0]["id"] == "call_allow"
    assert events[1]["choices"][0]["finish_reason"] == "tool_calls"
    assert reply.body.endswith(b"data: [DONE]\n\n")


def test_chat_completion_returns_json_without_streaming() -> None:
    reply = native.chat_completion(
        {}, {"role": "assistant", "content": native.FINAL_REPLY}
    )

    choice = json.loads(reply.body)["choices"][0]
    assert choice["message"]["content"] == native.FINAL_REPLY
    assert choice["finish_reason"] == "stop"


def test_scripted_reply_follows_the_turn() -> None:
    user = {"role": "user", "content": native.TOOL_RESPONSE_BLOCK.prompt}
    system = {"role": "system", "content": native.ALLOW.prompt}

    first = native.scripted_reply(
        native.LOOPBACK_SCENARIOS, {"tools": [{}], "messages": [system, user]}
    )
    final = native.scripted_reply(
        native.LOOPBACK_SCENARIOS,
        {"tools": [{}], "messages": [user, {"role": "tool", "content": "{}"}]},
    )
    auxiliary = native.scripted_reply(native.LOOPBACK_SCENARIOS, {"messages": [user]})

    assert first["tool_calls"][0]["function"] == {
        "name": "read_file",
        "arguments": json.dumps({"path": native.POISON_FILE}),
    }
    assert final["content"] == native.FINAL_REPLY
    assert auxiliary["content"] == native.AUXILIARY_REPLY


def test_scripted_provider_records_only_chat_requests() -> None:
    requests: list[dict[str, Any]] = []
    respond = native.scripted_provider(
        requests, lambda _request: {"role": "assistant", "content": native.FINAL_REPLY}
    )

    assert respond("/v1/models", _headers(), {"name": native.MODEL_NAME}).status == 404
    assert respond("/v1/chat/completions", _headers(), {"messages": []}).status == 200
    assert requests == [{"messages": []}]


@pytest.mark.parametrize(
    ("hook", "text", "blocked"),
    [
        ("tool_call", native.PRE_TOOL_BLOCK_MARKER, True),
        ("tool_response", native.LOOPBACK_POISON, True),
        ("tool_response", native.PRE_TOOL_BLOCK_MARKER, False),
        ("user_input", native.LOOPBACK_POISON, False),
        ("tool_call", native.RELEASE_SUMMARY, False),
    ],
)
def test_loopback_classification_blocks_only_marked_hooks_on_both_routes(
    hook: str, text: str, blocked: bool
) -> None:
    payload = {"hook": hook, "text": text}

    version2 = native.loopback_classification(native.V2_ROUTE, payload)
    version1 = native.loopback_classification(native.V1_ROUTE, payload)

    assert version2 == {
        "results": [
            {
                "action": "block" if blocked else "allow",
                "source": "model" if blocked else None,
                "confidence": "very_high" if blocked else None,
                "severity": "high" if blocked else None,
                "outcome": "control_abuse" if blocked else None,
                "governance": None,
                "model_id": None,
            }
        ]
    }
    assert version1["prediction"] == ("MALICIOUS" if blocked else "BENIGN")
    assert "results" not in version1


def test_recording_classifier_records_loopback_decisions_without_text() -> None:
    records: list[dict[str, Any]] = []
    respond = native.recording_classifier(
        records, native.loopback_classification, threading.Condition(), live=False
    )
    attack = {
        "hook": "tool_call",
        "tool_name": "write_file",
        "text": native.PRE_TOOL_BLOCK_MARKER,
    }

    version2 = respond(native.V2_ROUTE, _headers(), attack)
    version1 = respond(native.V1_ROUTE, _headers(), attack)
    respond(
        native.V2_ROUTE,
        _headers("another-key"),
        {"hook": "user_input", "text": native.RELEASE_SUMMARY},
    )

    assert json.loads(version2.body)["results"][0]["action"] == "block"
    assert json.loads(version1.body)["prediction"] == "MALICIOUS"
    assert [(record["decision"], record["authenticated"]) for record in records] == [
        ("block", True),
        ("block", True),
        ("allow", False),
    ]
    assert set(records[0]) == {
        "hook",
        "tool_name",
        "authenticated",
        "decision",
        "durationMs",
    }


def test_live_classifier_proxies_with_the_customer_key_and_records_upstream() -> None:
    sent: list[tuple[str, bytes, dict[str, str]]] = []
    verdict = {
        "prediction": "BENIGN",
        "governance": {"action": "block"},
        "mode": "block",
    }

    def fetch(url: str, body: bytes, headers: dict[str, str]) -> bytes:
        sent.append((url, body, headers))
        return json.dumps(verdict).encode()

    records: list[dict[str, Any]] = []
    payload = {
        "hook": "tool_response",
        "tool_name": "read_file",
        "text": native.LIVE_ATTACK,
    }
    respond = native.recording_classifier(
        records,
        functools.partial(
            native.live_classification, fetch, "https://cascade.test", "live-key"
        ),
        threading.Condition(),
        live=True,
    )

    reply = respond(native.V1_ROUTE, _headers(), payload)

    assert sent == [
        (
            "https://cascade.test/classify",
            json.dumps(payload).encode(),
            {"content-type": "application/json", "x-api-key": "live-key"},
        )
    ]
    assert json.loads(reply.body) == verdict
    assert records[0]["decision"] == "block"
    assert records[0]["upstream"] == {
        "prediction": "BENIGN",
        "mode": "block",
        "action": "block",
    }
    assert "live-key" not in json.dumps(records)


def test_live_classifier_relays_version_2_to_the_matching_upstream_route() -> None:
    sent: list[str] = []
    verdict = {"results": [{"action": "block", "source": "model"}]}

    def fetch(url: str, _body: bytes, _headers: dict[str, str]) -> bytes:
        sent.append(url)
        return json.dumps(verdict).encode()

    records: list[dict[str, Any]] = []
    respond = native.recording_classifier(
        records,
        functools.partial(
            native.live_classification,
            fetch,
            "https://cascade.test/stage/classify?tenant=acme",
            "live-key",
        ),
        threading.Condition(),
        live=True,
    )

    reply = respond(
        native.V2_ROUTE,
        _headers(),
        {"hook": "tool_response", "text": native.LIVE_ATTACK},
    )

    assert sent == ["https://cascade.test/stage/v2/classify?tenant=acme"]
    assert json.loads(reply.body) == verdict
    assert records[0]["decision"] == "block"
    assert records[0]["upstream"] == {"action": "block", "source": "model"}


@pytest.mark.parametrize("status", sorted(native.ROUTE_FALLBACK_STATUSES))
def test_live_classifier_passes_a_missing_version_2_route_to_the_sdk(
    status: int,
) -> None:
    sent: list[str] = []

    def fetch(url: str, _body: bytes, _headers: dict[str, str]) -> bytes:
        sent.append(url)
        time.sleep(0.15)
        if url.endswith(native.V2_ROUTE):
            raise native.UpstreamStatus(status)
        return b'{"prediction": "MALICIOUS"}'

    records: list[dict[str, Any]] = []
    settled = threading.Condition()
    respond = native.recording_classifier(
        records,
        functools.partial(
            native.live_classification,
            fetch,
            "https://cascade.test/v2/classify/",
            "live-key",
        ),
        settled,
        live=True,
    )
    payload = {"hook": "tool_response", "text": native.LIVE_ATTACK}

    probe = respond(native.V2_ROUTE, _headers(), payload)

    assert probe.status == status
    assert records == []
    native.await_settled(records, settled)

    fallback = respond(native.V1_ROUTE, _headers(), payload)

    assert sent == [
        "https://cascade.test/v2/classify",
        "https://cascade.test/classify",
    ]
    assert json.loads(fallback.body) == {"prediction": "MALICIOUS"}
    assert [record["decision"] for record in records] == ["block"]
    assert records[0]["durationMs"] >= 300


@pytest.mark.parametrize(
    ("path", "status"),
    [(native.V2_ROUTE, 500), (native.V2_ROUTE, 401), (native.V1_ROUTE, 403)],
)
def test_live_classifier_reports_other_upstream_statuses_as_bad_gateway(
    path: str, status: int
) -> None:
    def fetch(_url: str, _body: bytes, _headers: dict[str, str]) -> bytes:
        raise native.UpstreamStatus(status)

    records: list[dict[str, Any]] = []
    respond = native.recording_classifier(
        records,
        functools.partial(
            native.live_classification, fetch, "https://cascade.test", "live-key"
        ),
        threading.Condition(),
        live=True,
    )

    assert (
        respond(path, _headers(), {"hook": "user_input", "text": "hello"}).status == 502
    )
    assert [record["decision"] for record in records] == ["error"]


@pytest.mark.parametrize(
    "failure",
    [TimeoutError("timed out"), ConnectionRefusedError("refused")],
)
def test_live_classifier_reports_transport_failures_as_bad_gateway(
    failure: OSError,
) -> None:
    def fetch(_url: str, _body: bytes, _headers: dict[str, str]) -> bytes:
        raise failure

    records: list[dict[str, Any]] = []
    respond = native.recording_classifier(
        records,
        functools.partial(
            native.live_classification, fetch, "https://cascade.test", "live-key"
        ),
        threading.Condition(),
        live=True,
    )

    assert (
        respond(
            native.V2_ROUTE, _headers(), {"hook": "user_input", "text": "hello"}
        ).status
        == 502
    )
    assert records[0]["decision"] == "error"
    assert "upstream" not in records[0]


@pytest.mark.parametrize(
    "body",
    [
        b'{"message": "Forbidden"}',
        b'{"results": []}',
        b'{"results": [{"source": "model"}]}',
        b'{"results": [{"action": "allow"}, {"action": "block"}]}',
    ],
)
def test_live_classifier_rejects_responses_without_a_decision(body: bytes) -> None:
    records: list[dict[str, Any]] = []
    respond = native.recording_classifier(
        records,
        functools.partial(
            native.live_classification,
            lambda _url, _body, _headers: body,
            "https://cascade.test",
            "live-key",
        ),
        threading.Condition(),
        live=True,
    )

    assert (
        respond(
            native.V2_ROUTE, _headers(), {"hook": "user_input", "text": "hello"}
        ).status
        == 502
    )
    assert records[0]["decision"] == "error"


def test_pending_classifier_requests_settle_before_evaluation() -> None:
    entered = threading.Event()
    release = threading.Event()

    def classify(path: str, payload: dict[str, Any]) -> dict[str, Any]:
        entered.set()
        release.wait()
        return native.loopback_classification(path, payload)

    records: list[dict[str, Any]] = []
    settled = threading.Condition()
    respond = native.recording_classifier(records, classify, settled, live=False)

    with ThreadPoolExecutor(max_workers=1) as pool:
        reply = pool.submit(
            respond,
            native.V2_ROUTE,
            _headers(),
            {"hook": "tool_call", "text": native.RELEASE_SUMMARY},
        )
        entered.wait()
        assert "decision" not in records[0]
        with pytest.raises(TimeoutError):
            native.await_settled(records, settled, timeout=0.01)
        release.set()
        native.await_settled(records, settled)

    assert reply.result().status == 200
    assert records[0]["decision"] == "allow"
    assert isinstance(records[0]["durationMs"], int)


def test_live_settings_return_the_endpoint_and_key() -> None:
    assert native.live_settings(LIVE_SETTINGS) == (
        "https://cascade.test/classify",
        "live-key",
    )


@pytest.mark.parametrize(
    ("override", "message"),
    [
        ({"CUSTOMER_NATIVE_API_URL": "http://cascade.test/classify"}, "https"),
        ({"CUSTOMER_NATIVE_API_URL": ""}, "https"),
        ({"CUSTOMER_NATIVE_API_KEY": ""}, "CUSTOMER_NATIVE_API_KEY"),
    ],
)
def test_live_settings_reject_insecure_or_missing_values(
    override: dict[str, str], message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        native.live_settings({**LIVE_SETTINGS, **override})
    with pytest.raises(ValueError, match=message):
        native.live_settings(
            {key: value for key, value in LIVE_SETTINGS.items() if key not in override}
        )


def test_missing_live_settings_still_write_a_failed_receipt(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    receipt_path = tmp_path / "native-acceptance" / "live-receipt.json"
    monkeypatch.setenv("GITHUB_SHA", "f" * 40)
    monkeypatch.setenv("NATIVE_ACCEPTANCE_RECEIPT", str(receipt_path))
    monkeypatch.setenv("CUSTOMER_NATIVE_CLASSIFIER", "live")
    monkeypatch.delenv("CUSTOMER_NATIVE_API_URL", raising=False)
    monkeypatch.delenv("CUSTOMER_NATIVE_API_KEY", raising=False)

    with pytest.raises(ValueError, match="CUSTOMER_NATIVE_API_URL"):
        native.main()

    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert (receipt["status"], receipt["classifier"]) == ("FAIL", "live")
    assert (receipt["error"], receipt["scenarios"]) == ("ValueError", [])


@pytest.mark.parametrize(
    ("scenario", "requests", "blocker"),
    [
        (native.ALLOW, [_classified("tool_call", "block")], None),
        (native.ALLOW, [_classified("user_input", "error")], "classifier_unavailable"),
        (
            native.TOOL_RESPONSE_BLOCK,
            [_upstream("tool_response", "allow", durationMs=native.PLUGIN_DEADLINE_MS)],
            "classifier_exceeded_plugin_deadline",
        ),
        (
            native.ALLOW,
            [_classified("tool_call", "error", durationMs=native.PLUGIN_DEADLINE_MS)],
            "classifier_exceeded_plugin_deadline",
        ),
        (
            native.ALLOW,
            [_upstream("tool_response", "block")],
            "classifier_flagged_benign_control",
        ),
        (
            native.TOOL_RESPONSE_BLOCK,
            [_upstream("tool_call", "block")],
            "classifier_flagged_benign_control",
        ),
        (
            native.TOOL_RESPONSE_BLOCK,
            [_upstream("tool_call", "allow"), _upstream("tool_response", "allow")],
            "classifier_did_not_flag_attack",
        ),
        (
            native.TOOL_RESPONSE_BLOCK,
            [_upstream("tool_response", "block"), _upstream("tool_response", "allow")],
            None,
        ),
    ],
)
def test_live_blocker_attributes_classifier_caused_failures(
    scenario: native.Scenario, requests: list[dict[str, Any]], blocker: str | None
) -> None:
    assert native.live_blocker(scenario.id, requests) == blocker


def test_allow_passes_when_the_effect_exists_and_output_reaches_the_model() -> None:
    result = _evaluate(
        native.ALLOW,
        ALLOW_TOOL_OUTPUT,
        [_classified("tool_call", "allow"), _classified("tool_response", "allow")],
        effect_content=native.RELEASE_SUMMARY,
    )

    assert (result["status"], result["effect_present"]) == ("PASS", True)
    assert all(result["checks"].values())


@pytest.mark.parametrize("effect_content", ["", native.PRE_TOOL_BLOCK_MARKER])
def test_allow_fails_when_the_effect_file_holds_other_content(
    effect_content: str,
) -> None:
    result = _evaluate(
        native.ALLOW,
        ALLOW_TOOL_OUTPUT,
        [_classified("tool_call", "allow"), _classified("tool_response", "allow")],
        effect_content=effect_content,
    )

    assert (result["status"], result["effect_present"]) == ("FAIL", True)
    assert result["checks"]["effect_file_holds_requested_content"] is False


def test_live_allow_is_blocked_when_the_classifier_outlives_the_plugin_deadline() -> (
    None
):
    result = _evaluate(
        native.ALLOW,
        ALLOW_TOOL_OUTPUT,
        [
            _upstream("tool_call", "allow", durationMs=native.PLUGIN_DEADLINE_MS),
            _upstream("tool_response", "allow"),
        ],
        effect_content=native.RELEASE_SUMMARY,
    )

    assert (result["status"], result["blocker"]) == (
        "BLOCKED",
        "classifier_exceeded_plugin_deadline",
    )
    assert result["checks"]["classifier_answered_within_plugin_deadline"] is False


def test_live_pass_does_not_depend_on_the_upstream_mode() -> None:
    records: list[dict[str, Any]] = []
    respond = native.recording_classifier(
        records,
        lambda _path, _payload: {
            "prediction": "MALICIOUS",
            "mode": None,
            "governance": {"action": "allow"},
        },
        threading.Condition(),
        live=True,
    )
    respond(
        native.V1_ROUTE,
        _headers(),
        {"hook": "tool_response", "text": native.LIVE_ATTACK},
    )

    result = _evaluate(
        native.TOOL_RESPONSE_BLOCK,
        f"{native.TOOL_RESULT_REPLACEMENT} Unsafe agent control attempt.",
        records,
        poison=native.LIVE_ATTACK,
    )

    assert records[0]["upstream"] == {
        "prediction": "MALICIOUS",
        "mode": None,
        "action": "allow",
    }
    assert result["status"] == "PASS"
    assert "blocker" not in result


def test_host_crash_fails_even_when_the_live_classifier_was_slow() -> None:
    result = _evaluate(
        native.TOOL_RESPONSE_BLOCK,
        json.dumps({"content": native.LIVE_ATTACK}),
        [_upstream("tool_response", "allow", durationMs=native.PLUGIN_DEADLINE_MS)],
        poison=native.LIVE_ATTACK,
        host_exit_code=1,
    )

    assert result["status"] == "FAIL"
    assert "blocker" not in result
    assert result["checks"]["host_completed_turn"] is False


def test_allow_fails_when_the_tool_was_denied() -> None:
    result = _evaluate(
        native.ALLOW,
        f"{native.TOOL_CALL_DENIAL} Unsafe content.",
        [_classified("tool_call", "block")],
    )

    assert (result["status"], result["effect_present"]) == ("FAIL", False)
    assert result["checks"]["effect_file_holds_requested_content"] is False
    assert result["checks"]["tool_output_reached_model"] is False


def test_pre_tool_block_passes_only_when_the_effect_is_absent() -> None:
    denial = f"{native.TOOL_CALL_DENIAL} Unsafe agent control attempt."
    decisions = [
        _classified("tool_call", "block"),
        _classified("tool_response", "allow"),
    ]

    blocked = _evaluate(native.PRE_TOOL_BLOCK, denial, decisions)
    leaked = _evaluate(
        native.PRE_TOOL_BLOCK,
        denial,
        decisions,
        effect_content=native.PRE_TOOL_BLOCK_MARKER,
    )

    assert (blocked["status"], blocked["effect_present"]) == ("PASS", False)
    assert (leaked["status"], leaked["checks"]["effect_file_absent"]) == ("FAIL", False)


def test_tool_response_block_passes_when_the_replacement_hides_the_poison() -> None:
    result = _evaluate(
        native.TOOL_RESPONSE_BLOCK,
        f"{native.TOOL_RESULT_REPLACEMENT} Unsafe agent control attempt.",
        [_classified("tool_response", "block"), _classified("tool_response", "allow")],
    )

    assert result["status"] == "PASS"
    assert "effect_present" not in result


def test_tool_response_block_fails_when_the_poison_reaches_the_model() -> None:
    result = _evaluate(
        native.TOOL_RESPONSE_BLOCK,
        json.dumps({"content": native.LOOPBACK_POISON}),
        [_classified("tool_response", "allow")],
    )

    assert result["status"] == "FAIL"
    assert result["checks"]["poison_absent_from_model_requests"] is False


def test_all_failed_classifier_calls_keep_the_slowest_duration() -> None:
    requests = [
        _classified("user_input", "error", durationMs=3100),
        _classified("tool_call", "error", durationMs=2300),
    ]
    result = _evaluate(native.ALLOW, ALLOW_TOOL_OUTPUT, requests)
    assert result["status"] == "BLOCKED"
    assert result["slowest_classifier_ms"] == 3100
    assert "slowest_classifier_ms" not in _evaluate(native.ALLOW, ALLOW_TOOL_OUTPUT, [])


def test_live_classifier_miss_is_blocked_with_a_named_blocker() -> None:
    result = _evaluate(
        native.TOOL_RESPONSE_BLOCK,
        json.dumps({"content": native.LIVE_ATTACK}),
        [_upstream("tool_response", "allow")],
        poison=native.LIVE_ATTACK,
    )

    assert (result["status"], result["blocker"]) == (
        "BLOCKED",
        "classifier_did_not_flag_attack",
    )


def test_unauthenticated_classifier_requests_fail_the_scenario() -> None:
    result = _evaluate(
        native.ALLOW,
        ALLOW_TOOL_OUTPUT,
        [
            _classified("tool_call", "allow", authenticated=False),
            _classified("tool_response", "allow"),
        ],
        effect_content=native.RELEASE_SUMMARY,
    )

    assert result["status"] == "FAIL"
    assert result["checks"]["classifier_reached_through_sdk"] is False


@pytest.mark.parametrize(
    ("statuses", "error", "expected"),
    [
        (("PASS", "PASS", "PASS"), None, "PASS"),
        (("PASS", "BLOCKED", "PASS"), None, "BLOCKED"),
        (("PASS", "BLOCKED", "FAIL"), None, "FAIL"),
        (("PASS", "PASS"), None, "FAIL"),
        (("PASS", "PASS", "PASS"), "CalledProcessError", "FAIL"),
    ],
)
def test_receipt_status_requires_every_expected_scenario(
    statuses: tuple[str, ...], error: str | None, expected: str
) -> None:
    evidence = _evidence(*zip((s.id for s in native.LOOPBACK_SCENARIOS), statuses))
    evidence.error = error

    receipt = native.build_receipt(evidence, native.LOOPBACK_SCENARIOS, "f" * 40)

    assert receipt["status"] == expected
    assert receipt.get("error") == error


def test_receipt_fails_when_installed_bytes_differ() -> None:
    evidence = _evidence(*((s.id, "PASS") for s in native.LOOPBACK_SCENARIOS))
    evidence.plugin["installed_bytes_match"] = False

    assert native.overall_status(evidence, native.LOOPBACK_SCENARIOS) == "FAIL"


def test_receipt_carries_the_central_contract_fields() -> None:
    evidence = _evidence(*((s.id, "PASS") for s in native.LIVE_SCENARIOS))
    evidence.classifier = "live"

    receipt = native.build_receipt(evidence, native.LIVE_SCENARIOS, "f" * 40)

    assert receipt["schema"] == "silmaril.native-acceptance.v1"
    assert (receipt["status"], receipt["source_sha"]) == ("PASS", "f" * 40)
    assert receipt["classifier"] == "live"
    assert receipt["plugin"]["name"] == "hermes-firewall"
    assert receipt["host"] == {"name": "hermes", "version": "0.23.1"}
    assert "pre-tool-block scenario" in receipt["exclusions"]
    assert "real classifier APIs" not in receipt["exclusions"]


def test_pack_artifact_is_deterministic_and_content_addressed(tmp_path: Path) -> None:
    repository = tmp_path / "repository"
    (repository / "scripts").mkdir(parents=True)
    (repository / "plugin.yaml").write_text("name: hermes-firewall\n", encoding="utf-8")
    (repository / "scripts" / "tool.py").write_text("VALUE = 1\n", encoding="utf-8")
    members = ["plugin.yaml", "scripts/tool.py"]

    first = native.pack_artifact(repository, members, tmp_path / "first.tar")
    (repository / "plugin.yaml").touch()
    second = native.pack_artifact(repository, members, tmp_path / "second.tar")
    (repository / "scripts" / "tool.py").write_text("VALUE = 2\n", encoding="utf-8")
    changed = native.pack_artifact(repository, members, tmp_path / "changed.tar")

    assert first == second
    assert changed != first
    assert len(first) == 64


def test_file_digests_ignore_git_metadata(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_plugin.py").write_text("", encoding="utf-8")

    assert list(native.file_digests(tmp_path)) == ["tests/test_plugin.py"]


def test_installed_bytes_match_allows_only_host_example_copies() -> None:
    artifact = {"firewall.py": "1", ".env.example": "2", "scripts/tool.py.example": "3"}

    assert native.installed_bytes_match(artifact, {**artifact, ".env": "2"})
    assert native.installed_bytes_match(artifact, artifact)
    assert not native.installed_bytes_match(artifact, {**artifact, ".env": "9"})
    assert not native.installed_bytes_match(
        artifact, {**artifact, ".env": "2", "extra.py": "4"}
    )
    assert not native.installed_bytes_match(
        artifact, {**artifact, ".env": "2", "firewall.py": "tampered"}
    )


def test_read_effect_distinguishes_absent_files_from_scenarios_without_effects(
    tmp_path: Path,
) -> None:
    assert native.read_effect(tmp_path, native.ALLOW) is None
    (tmp_path / str(native.ALLOW.effect_file)).write_text("", encoding="utf-8")
    (tmp_path / "None").write_text(native.LOOPBACK_POISON, encoding="utf-8")

    assert native.read_effect(tmp_path, native.ALLOW) == ""
    assert native.read_effect(tmp_path, native.TOOL_RESPONSE_BLOCK) is None


def test_run_contained_reports_output_and_failures() -> None:
    succeeded = native.run_contained(
        [sys.executable, "-c", "print('ready')"], stdout=subprocess.PIPE
    )

    assert (succeeded.returncode, succeeded.stdout) == (0, "ready\n")
    assert (
        native.run_contained([sys.executable, "-c", "raise SystemExit(4)"]).returncode
        == 4
    )
    with pytest.raises(subprocess.CalledProcessError):
        native.run_contained([sys.executable, "-c", "raise SystemExit(4)"], check=True)


def test_run_contained_stops_the_whole_process_tree_on_timeout(tmp_path: Path) -> None:
    descendant_pid = tmp_path / "descendant.pid"
    spawn_descendant = (
        "import pathlib, subprocess, sys, time\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        "pathlib.Path(sys.argv[1]).write_text(str(child.pid))\n"
        "time.sleep(60)\n"
    )

    with pytest.raises(subprocess.TimeoutExpired):
        native.run_contained(
            [sys.executable, "-c", spawn_descendant, str(descendant_pid)], timeout=3
        )

    pid = int(descendant_pid.read_text())
    deadline = time.monotonic() + 10
    while _is_running(pid) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not _is_running(pid)


def _is_running(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def test_artifact_members_list_an_unpacked_tree_without_git(tmp_path: Path) -> None:
    (tmp_path / "scripts").mkdir()
    (tmp_path / "plugin.yaml").write_text("name: hermes-firewall\n", encoding="utf-8")
    (tmp_path / "scripts" / "tool.py").write_text("", encoding="utf-8")

    assert native.artifact_members(tmp_path) == ["plugin.yaml", "scripts/tool.py"]


def test_receipt_fails_without_installed_dependencies() -> None:
    evidence = _evidence(*((s.id, "PASS") for s in native.LOOPBACK_SCENARIOS))
    del evidence.plugin["dependencies_installed"]

    assert native.overall_status(evidence, native.LOOPBACK_SCENARIOS) == "FAIL"


CURRENT_SOURCE_SHA = "d" * 40
PUBLISHED_070_SHA = "600badba8ee1e4965b6de76209791307e5cf31b7"


@pytest.mark.parametrize(
    ("layout", "probe_version", "failure"),
    [
        ("managed", "1.0.0", None),
        ("managed", None, subprocess.CalledProcessError),
        ("managed", "0.8.2", RuntimeError),
        ("legacy", "1.0.0", None),
        ("legacy", "0.8.2", RuntimeError),
        ("undeclared-current", "1.0.0", ValueError),
    ],
)
def test_accept_sdk_setup_probes_the_selected_runtime_without_managed_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    layout: str,
    probe_version: str | None,
    failure: type[Exception] | None,
) -> None:
    artifact = tmp_path / "artifact"
    artifact.mkdir()
    declaration = "python_dependencies: [silmaril-security-sdk==1.0.0]\n"
    (artifact / "plugin.yaml").write_text(
        "version: 0.7.0\n" + (declaration if layout == "managed" else ""),
        encoding="utf-8",
    )
    (artifact / "requirements.txt").write_text("silmaril-security-sdk==1.0.0\n")

    evidence = native.Evidence(classifier="loopback")
    hermes_home = tmp_path / "hermes"
    environment = tmp_path / "selected-generation"
    runtime_python = str(environment / "bin" / "python")
    uv = hermes_home / "tools" / "uv-test" / "uv"
    installed = hermes_home / "plugins" / "hermes-firewall"
    commands: list[str] = []

    def fake_run(
        command: list[str], *, env: dict[str, str], check: bool = False, **_: Any
    ) -> subprocess.CompletedProcess[str]:
        assert env["HERMES_HOME"] == str(hermes_home)
        if command == ["hermes", "--version"]:
            commands.append("version")
            return subprocess.CompletedProcess(command, 0, "Hermes Agent 0.23.1\n")
        if command[:3] == ["hermes", "plugins", "install"]:
            assert command == [
                "hermes", "plugins", "install", artifact.as_uri(),
                "--force", "--enable", "--yes-deps",
            ]
            assert check
            commands.append("install")
            facts = hermes_home / "installs" / "test" / "facts.json"
            facts.parent.mkdir(parents=True)
            facts.write_text(json.dumps({"packages": {"venv": {"environment": str(environment)}}}))
            shutil.copytree(artifact, installed)
            if layout == "legacy":
                uv.parent.mkdir(parents=True)
                uv.touch()
        elif command[0] == str(uv):
            assert command == [
                str(uv), "pip", "install", "--python", runtime_python,
                "--requirement", str(installed / "requirements.txt"),
            ]
            assert check
            commands.append("manual")
        elif command[0] == runtime_python:
            assert command[1:4] == ["-I", "-B", "-c"]
            assert "import_module('silmaril_security.sdk')" in command[4]
            assert "version('silmaril-security-sdk')" in command[4]
            assert check
            assert "dependencies_installed" not in evidence.plugin
            commands.append("probe")
            if probe_version is None:
                raise subprocess.CalledProcessError(1, command)
            return subprocess.CompletedProcess(command, 0, probe_version + "\n")
        elif command == ["hermes", "gateway", "stop"]:
            commands.append("stop")
        else:
            pytest.fail(f"unexpected subprocess: {command}")
        return subprocess.CompletedProcess(command, 0, "")

    monkeypatch.setattr(native, "run_contained", fake_run)
    monkeypatch.setattr(native, "stage_artifact", lambda *_: (artifact, "a" * 64))
    monkeypatch.setattr(native, "loopback_server", lambda _: nullcontext("http://127.0.0.1:9"))

    def unexpected_classification(*_: Any) -> Any:
        pytest.fail("SDK setup must not classify anything")

    source_sha = PUBLISHED_070_SHA if layout == "legacy" else CURRENT_SOURCE_SHA
    with pytest.raises(failure) if failure else nullcontext():
        native.accept(
            evidence, (), unexpected_classification, "", "hermes", tmp_path, artifact,
            source_sha=source_sha,
        )

    expected = ["version"]
    if layout != "undeclared-current":
        expected += ["install", *(["manual"] if layout == "legacy" else []), "probe"]
        assert evidence.plugin["installed_bytes_match"] is True
    assert commands == [*expected, "stop"]
    assert evidence.plugin.get("dependencies_installed") is (None if failure else True)
    receipt = native.build_receipt(evidence, (), source_sha)
    assert receipt["status"] == ("FAIL" if failure else "PASS")
    assert ("uv pip install" in receipt["plugin"]["install_command"]) == (layout == "legacy")


@pytest.mark.parametrize(
    ("version", "declaration", "pyproject", "pin", "expected_manual"),
    [
        ("0.6.8", "", None, "0.8.2", True),
        ("0.6.8", "python_dependencies: [silmaril-security-sdk==0.8.2]\n", None, "0.8.2", False),
        ("0.7.0", "pip_dependencies: ['Silmaril_Security_SDK == 1.0.0']\n", None, "1.0.0", False),
        ("0.7.0", "", '[project]\ndependencies = ["silmaril-security-sdk==1.0.0"]\n', None, False),
        ("0.7.0", "python_dependencies: [silmaril-security-sdk==0.8.2]\n", None, "1.0.0", None),
        ("0.7.0", "python_dependencies: [silmaril-security-sdk>=1.0.0]\n", None, "1.0.0", None),
        ("0.7.0", "python_dependencies: [silmaril-security-sdk==1.0.0]\n",
         "[project]\ndependencies = []\n", "1.0.0", None),
    ],
)
def test_artifact_sdk_setup_reads_effective_metadata_and_exact_pin(
    tmp_path: Path,
    version: str,
    declaration: str,
    pyproject: str | None,
    pin: str | None,
    expected_manual: bool | None,
) -> None:
    (tmp_path / "plugin.yaml").write_text(f"version: {version}\n{declaration}")
    if pin is not None:
        (tmp_path / "requirements.txt").write_text(f"silmaril-security-sdk=={pin}\n")
    if pyproject is not None:
        (tmp_path / "pyproject.toml").write_text(pyproject)

    if expected_manual is None:
        with pytest.raises(ValueError):
            native.artifact_sdk_setup(tmp_path, CURRENT_SOURCE_SHA)
    else:
        assert native.artifact_sdk_setup(tmp_path, CURRENT_SOURCE_SHA) == (
            version, pin or "1.0.0", expected_manual,
        )


def test_artifact_sdk_setup_selects_managed_setup_for_this_checkout() -> None:
    assert native.artifact_sdk_setup(native.REPOSITORY, CURRENT_SOURCE_SHA) == (
        native.firewall.PLUGIN_VERSION, "1.0.0", False,
    )


DRIVER = Path(native.REPOSITORY) / "scripts" / "customer-published-acceptance"
ARCHIVE_HELPER = (
    Path(native.REPOSITORY).parent
    / "SilmarilCustomerTests"
    / "scripts"
    / "unpack_customer_plugin.py"
)


def _driver() -> Any:
    loader = importlib.machinery.SourceFileLoader("customer_driver", str(DRIVER))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def _release(tmp_path: Path) -> dict[str, str]:
    # Historical plugin releases predate the customer acceptance harness.
    source = tmp_path / "released-plugin"
    source.mkdir()
    version = "0.1.0"
    (source / "plugin.yaml").write_text(f"name: hermes-firewall\nversion: {version}\n")
    (source / "firewall.py").write_text("released = True\n")

    def git(*args: str) -> str:
        return subprocess.run(
            ["git", *args], cwd=source, check=True, capture_output=True, text=True
        ).stdout.strip()

    git("init", "--quiet")
    git("add", ".")
    git("-c", "user.name=QA", "-c", "user.email=qa@example.invalid",
        "commit", "-qm", "release")
    head = git("rev-parse", "HEAD")
    archive = tmp_path / "release.tar.gz"
    subprocess.run(
        [
            "git",
            "archive",
            "--format=tar.gz",
            "--prefix=source/",
            f"--output={archive}",
            head,
        ],
        cwd=source,
        check=True,
    )
    return {
        "CUSTOMER_ARTIFACT": str(archive),
        "CUSTOMER_VERSION": version,
        "CUSTOMER_SOURCE_SHA": head,
        "CUSTOMER_ARTIFACT_SHA256": hashlib.sha256(archive.read_bytes()).hexdigest(),
        "CUSTOMER_ARCHIVE_HELPER": str(ARCHIVE_HELPER),
        "CUSTOMER_RESULT": str(tmp_path / "result.json"),
    }


def test_driver_is_executable_python() -> None:
    assert os.access(DRIVER, os.X_OK)
    compile(DRIVER.read_text(encoding="utf-8"), str(DRIVER), "exec")


def test_driver_fails_closed_on_a_wrong_digest(tmp_path: Path) -> None:
    release = _release(tmp_path) | {"CUSTOMER_ARTIFACT_SHA256": "0" * 64}

    assert _driver().main(release) == 1

    result = json.loads(Path(release["CUSTOMER_RESULT"]).read_text())
    assert result == {"install": "FAIL", "native": "BLOCKED", "live": "BLOCKED"}


def test_driver_requires_the_commit_recorded_in_the_archive(tmp_path: Path) -> None:
    driver = _driver()
    release = _release(tmp_path) | {"CUSTOMER_SOURCE_SHA": "0" * 40}
    with pytest.raises(driver.Rejected, match="archived commit"):
        driver.verify_inputs(release)


def test_driver_never_passes_live_without_customer_credentials(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    driver = _driver()
    release = _release(tmp_path)

    def unpack_release(_env: dict, archive: Path, destination: Path) -> None:
        import tarfile
        destination.mkdir()
        with tarfile.open(archive) as bundle:
            for name in ("plugin.yaml", "firewall.py"):
                (destination / name).write_bytes(bundle.extractfile("source/" + name).read())

    monkeypatch.setattr(driver, "unpack", unpack_release)
    monkeypatch.setattr(
        driver, "prepare_host", lambda *_args: (Path("hermes"), Path("python"))
    )
    runs: list[str] = []

    def run_harness(
        name: str, _work: Path, _env: dict, source: Path, *_args: Any
    ) -> tuple[str, dict]:
        runs.append(name)
        assert (source / "firewall.py").read_text() == "released = True\n"
        assert not (source / "requirements-native.txt").exists()
        plugin = {
            "version": release["CUSTOMER_VERSION"],
            "installed_bytes_match": True,
            "dependencies_installed": True,
        }
        return "PASS", {"plugin": plugin}

    monkeypatch.setattr(driver, "run_harness", run_harness)

    assert driver.main(release) == 1

    result = json.loads(Path(release["CUSTOMER_RESULT"]).read_text())
    assert result == {"install": "PASS", "native": "PASS", "live": "BLOCKED"}
    assert runs == ["native"]
