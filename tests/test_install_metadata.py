from __future__ import annotations

import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SDK_PIN = "silmaril-security-sdk==1.0.0"


class InstallMetadataTests(unittest.TestCase):
    def test_hermes_manifest_declares_the_manual_sdk_pin(self) -> None:
        requirements = (ROOT / "requirements.txt").read_text(encoding="utf-8")
        self.assertIn(SDK_PIN, requirements.splitlines())
        manifest = (ROOT / "plugin.yaml").read_text(encoding="utf-8")
        self.assertRegex(manifest, rf"(?m)^python_dependencies:\n  - {re.escape(SDK_PIN)}$")

    def test_manual_sdk_steps_precede_first_gateway_restart(self) -> None:
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        install_guide = readme.split("## Install\n", 1)[1].split("\n## Behavior\n", 1)[0]
        after_install = (ROOT / "after-install.md").read_text(encoding="utf-8")

        for guide, text in (("README.md", install_guide), ("after-install.md", after_install)):
            with self.subTest(guide=guide):
                before_restart, restart, _ = text.partition("hermes gateway restart")
                self.assertTrue(restart, "missing gateway restart command")
                self.assertRegex(
                    before_restart,
                    rf"(?m)^uv pip install --python \S+ {re.escape(SDK_PIN)}$",
                )

    def test_noninteractive_acceptance_consents_to_sdk_dependencies(self) -> None:
        from scripts.native_acceptance import INSTALL_FLAGS

        self.assertIn("--yes-deps", INSTALL_FLAGS)
