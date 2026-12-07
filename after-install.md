# Hermes Firewall Installed

This fail-open Silmaril SDK firewall plugin, version 0.7.1, requires Hermes
0.23.1 or newer.

It classifies `pre_llm_call`, `pre_auxiliary_call`, `post_auxiliary_call`,
`pre_tool_call`, `post_tool_call`, `transform_tool_result`,
`transform_llm_output`, `subagent_start`, and `subagent_stop` with the Silmaril
Security SDK. SDK output is logged for each call without raw classified text.
SDK failures are logged and fail open. A
`FirewallBlockedException` supplies its typed result for the effective-mode
decision and is not treated as an outage. A valid
`SILMARIL_MODE` wins. The deprecated `HERMES_FIREWALL_BLOCK_MALICIOUS` flag is
consulted only when `SILMARIL_MODE` is absent or blank; a nonempty invalid
`SILMARIL_MODE` skips the legacy flag. If those rules select no local mode, a
historical response mode remains accepted only for compatibility, and a
mode-less response falls back to Shadow without blocking tools, injecting
context, or rewriting results. Set `SILMARIL_MODE=warn` or
`SILMARIL_MODE=block` explicitly when that handling is intended.
The supported local modes are exactly Shadow, Warn, and Block. A result is a
block candidate when its `action` is `block`. A block whose `source` is
`governance` is recorded with a benign model prediction and uses readable
policy-denial copy.

Hook decisions are also written as private, bounded `LocalProtectionEventV1`
records under `~/Library/Application Support/Silmaril/Evidence/incoming`.
These records contain redacted metadata only and never claim a real-world
outcome was verified. Set `SILMARIL_LOCAL_EVENT_DIR` only when the incoming
directory must be overridden.

`post_tool_call`, `pre_auxiliary_call`, `post_auxiliary_call`,
`subagent_start`, and `subagent_stop` are observe-only. Auxiliary hooks use
bounded sanitized request/response surfaces, correlate logical requests and
attempts, and never claim prevention. Block candidates at those boundaries
record native action unavailable.
Block can veto `pre_llm_call` before inference and `pre_tool_call` before
execution. At `transform_tool_result` and `transform_llm_output`, Block replaces
malicious tool results and assistant output with fixed, content-free text.
Hermes holds assistant streaming until the final transform completes in every
mode. Warn returns bounded context from `pre_llm_call` and appends that warning
at `transform_tool_result`.

If this module is directly imported under an older host that bypasses the
manifest gate, prompt veto remains observational and final-output registration
falls back to the old unheld API. Such a host cannot guarantee pre-inference
prompt blocking or pre-delivery replacement, and the plugin does not claim
those native actions in evidence.

```bash
SILMARIL_MODE=block
```

If Hermes prepared the declared SDK dependency when enabling the plugin, no
manual install is needed. Otherwise, install the pin before restarting Hermes,
using the Python interpreter that runs the gateway:

```bash
uv pip install --python /path/to/hermes/python silmaril-security-sdk==1.0.0
```

Set required `SILMARIL_API_KEY` and `SILMARIL_API_URL` in the Hermes
environment before restarting Hermes. `SILMARIL_ENDPOINT_ID` is optional.

The repository includes `.env.example` for the required API settings and the
current optional overrides. The deprecated `HERMES_FIREWALL_BLOCK_MALICIOUS`
flag is documented in the README and is not listed in `.env.example`.
Configuration is read from the Hermes process environment at hook execution
time. Do not commit real API keys.

After enabling the plugin and preparing the SDK, restart Hermes to load it:

```bash
hermes gateway restart
```

To open the public Silmaril Firewall demo after configuring Hermes:

```bash
python scripts/open_playground.py --open
```

The launcher prints or opens `https://app.silmaril.dev/demo/setup-complete`,
supports `--route playground` and `--json`, and never prints `SILMARIL_API_KEY`.
If an explicit `--open` request cannot open a browser, it keeps the URL on
standard output, writes a diagnostic to standard error, and exits nonzero.
