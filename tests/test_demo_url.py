"""Check URL construction without launching a browser."""

from scripts.open_playground import build_demo_url


def test_demo_url_scheme_case():
    assert build_demo_url("HTTP://localhost:3001") == "http://localhost:3001/demo/setup-complete"
    assert build_demo_url("HtTpS://example.org") == "https://example.org/demo/setup-complete"
    assert build_demo_url("example.org") == "https://example.org/demo/setup-complete"
