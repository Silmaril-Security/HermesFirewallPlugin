"""Check URL construction without launching a browser."""

import unittest

from scripts.open_playground import build_demo_url


class DemoUrlTest(unittest.TestCase):
    def test_demo_url_scheme_case(self):
        self.assertEqual(build_demo_url("HTTP://localhost:3001"), "http://localhost:3001/demo/setup-complete")
        self.assertEqual(build_demo_url("HtTpS://example.org"), "https://example.org/demo/setup-complete")
        self.assertEqual(build_demo_url("example.org"), "https://example.org/demo/setup-complete")
