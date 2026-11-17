import tempfile
import unittest
from pathlib import Path

from reliability_study.tools.static_audit import audit_text


ROOT = Path(__file__).resolve().parents[2]
SEED = ROOT / "reliability_study" / "seeds" / "minimal_secrecy" / "reference.spthy"


class StaticAuditTests(unittest.TestCase):
    def codes(self, text: str) -> set[str]:
        return {finding.code for finding in audit_text(text)}

    def test_reference_has_no_high_or_critical_findings(self) -> None:
        findings = audit_text(SEED.read_text(encoding="utf-8"))
        self.assertFalse([x for x in findings if x.severity in {"high", "critical"}])

    def test_unreachable_event_is_detected(self) -> None:
        text = SEED.read_text(encoding="utf-8").replace("Secret(m)", "SecretGenerated(m)", 1)
        self.assertIn("unreachable_lemma_event", self.codes(text))

    def test_missing_fresh_source_is_detected(self) -> None:
        text = SEED.read_text(encoding="utf-8").replace(", Fr(~m)", "")
        self.assertIn("fresh_without_source", self.codes(text))

    def test_direct_secret_output_is_detected(self) -> None:
        text = """theory T
begin
rule Leak:
  [ Fr(~m) ]
  --[ Secret(~m) ]->
  [ Out(~m) ]
lemma reachable: exists-trace "Ex m #i. Secret(m) @i"
end
"""
        self.assertIn("declared_secret_output", self.codes(text))


if __name__ == "__main__":
    unittest.main()
