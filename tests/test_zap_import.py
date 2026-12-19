import json
import tempfile
import unittest
from pathlib import Path

from zap_report import read_zap_report


class ZapImportTests(unittest.TestCase):
    def import_sites(self, sites):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "zap.json"
            path.write_text(json.dumps({"site": sites}), encoding="utf-8-sig")
            return read_zap_report(path)

    def test_severity_mapping_and_private_evidence(self):
        alerts = [{"name": "Учебное правило", "pluginid": 100 + level,
                   "riskcode": str(level), "instances": [{"evidence": "PRIVATE_FIXTURE"}]}
                  for level in range(4)]
        result = self.import_sites([{"@name": "http://localhost", "alerts": alerts}])
        self.assertEqual(result.errors, [])
        self.assertEqual(result.checked, 1)
        self.assertEqual([f["severity"] for f in result.findings], ["info", "low", "medium", "high"])
        self.assertNotIn("PRIVATE_FIXTURE", json.dumps(result.findings))

    def test_malformed_second_site_discards_partial_import(self):
        valid = {"@name": "http://localhost", "alerts": [
            {"name": "Example", "pluginid": 10, "riskcode": 1}]}
        result = self.import_sites([valid, {"alerts": "invalid"}])
        self.assertEqual(result.checked, 0)
        self.assertEqual(result.findings, [])
        self.assertEqual([error["code"] for error in result.errors], ["ZAP_REPORT_INVALID"])

    def test_clean_site_is_successfully_checked(self):
        result = self.import_sites([{"@name": "http://localhost", "alerts": []}])
        self.assertEqual(result.checked, 1)
        self.assertEqual(result.findings, [])
        self.assertEqual(result.errors, [])
