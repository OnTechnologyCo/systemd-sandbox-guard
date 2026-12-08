import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "cli"))

import systemd_sandbox_guard  # noqa: E402


class TestSystemdSandboxGuard(unittest.TestCase):
    def test_hardened_service_scores_100(self) -> None:
        unit = (ROOT / "samples" / "hardened.service").read_text(encoding="utf-8")
        report = systemd_sandbox_guard.audit_systemd_unit(unit)
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["grade"], "SANDBOXED_SAFE")
        self.assertEqual(report["findingCount"], 0)

    def test_exposed_service_catches_all_8_rules(self) -> None:
        unit = (ROOT / "samples" / "exposed.service").read_text(encoding="utf-8")
        report = systemd_sandbox_guard.audit_systemd_unit(unit)
        rule_ids = {f["rule_id"] for f in report["findings"]}
        expected = {f"SYS-00{i}" for i in range(1, 9)}
        self.assertEqual(rule_ids, expected)
        self.assertEqual(report["score"], 0)
        self.assertEqual(report["grade"], "EXPOSED")


if __name__ == "__main__":
    unittest.main(verbosity=2)
