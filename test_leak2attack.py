"""Unit tests for leak2attack.py. Run: python -m unittest -v test_leak2attack"""
import csv
import json
import os
import tempfile
import unittest
from datetime import timedelta, timezone

import leak2attack as L

HERE = os.path.dirname(os.path.abspath(__file__))
EDT = timezone(timedelta(hours=-4))
HEADER = ["Tag Name", "Date/Time", "Artifact Type", "Data Source", "Source File", "Comment"]


def make_csv(rows, header=HEADER):
    f = tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, newline="", encoding="utf-8")
    w = csv.writer(f)
    w.writerow(header)
    w.writerows(rows)
    f.close()
    return f.name


class TestLeak2Attack(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lookup = L.load_tags(os.path.join(HERE, "tags.json"))

    def load(self, rows, header=HEADER):
        return L.load_findings(make_csv(rows, header), self.lookup, EDT)

    # ---- milestone 3 tests, kept as regression tests
    def test_T4_known_tag_maps_to_attack(self):
        f, _, _ = self.load([["usb_exfil", "2015-03-24 13:58:00", "USB Device Attached", "PC", "RM#2", ""]])
        self.assertEqual(f[0]["id"], "T1052.001")

    def test_T5_same_source_counted_once(self):
        rows = [["file_wipe", f"2015-03-25 15:1{i}:00", "Recycle Bin", "PC", f"x{i}", ""] for i in range(3)]
        rows.append(["file_wipe", "2015-03-25 15:20:00", "Prefetch", "PC", "ERASER", ""])
        f, _, _ = self.load(rows)
        t = {r["id"]: r for r in L.score_techniques(f, self.lookup)}["T1070.004"]
        self.assertEqual((t["findings"], t["score"]), (4, 2))

    def test_T6_unknown_tag_reported_not_dropped(self):
        f, rej, _ = self.load([["teleport", "2015-03-24 13:58:00", "X", "PC", "", ""]])
        self.assertEqual(len(f), 0)
        self.assertIn("unknown tag", rej[0]["reason"])

    def test_T7_utc_to_edt(self):
        f, _, _ = self.load([["usb_exfil", "2015-03-24 13:58:00", "USB Device Attached", "PC", "", ""]])
        self.assertEqual(f[0]["time_local"].strftime("%H:%M"), "09:58")

    def test_T8_single_source_flagged(self):
        f, _, _ = self.load([["mail_delete", "2015-03-25 15:00:00", "Email Messages", "PC", "", ""]])
        t = {r["id"]: r for r in L.score_techniques(f, self.lookup)}["T1070.008"]
        self.assertEqual(t["status"], "FLAG")

    # ---- new in v1.0: malformed and adversarial input
    def test_formula_injection_neutralized(self):
        for bad in ("=HYPERLINK(\"x\")", "+1", "-1+1", "@SUM(A1)"):
            self.assertTrue(L.safe_cell(bad).startswith("'"))
        self.assertEqual(L.safe_cell("normal.docx"), "normal.docx")

    def test_homoglyph_tag_rejected(self):
        _, rej, _ = self.load([["usb_\u0435xfil", "2015-03-24 13:58:00", "LNK", "PC", "", ""]])
        self.assertIn("non-ASCII", rej[0]["reason"])

    def test_case_and_space_normalized(self):
        f, _, _ = self.load([["  USB-Exfil ", "2015-03-24 13:58:00", "LNK", "PC", "", ""]])
        self.assertEqual(f[0]["id"], "T1052.001")

    def test_bad_timestamp_rejected(self):
        _, rej, _ = self.load([["usb_exfil", "yesterday", "LNK", "PC", "", ""]])
        self.assertIn("timestamp", rej[0]["reason"])

    def test_missing_source_rejected(self):
        _, rej, _ = self.load([["usb_exfil", "2015-03-24 13:58:00", "", "PC", "", ""]])
        self.assertIn("corroborate", rej[0]["reason"])

    def test_exact_duplicate_rejected(self):
        row = ["usb_exfil", "2015-03-24 13:58:00", "LNK", "PC", "F:\\a", ""]
        f, rej, _ = self.load([row, row])
        self.assertEqual((len(f), rej[0]["reason"]), (1, "exact duplicate row"))

    def test_timestomp_outside_window_warns(self):
        f, _, warn = self.load([["file_wipe", "1970-01-01 00:00:00", "Prefetch", "PC", "", ""]])
        self.assertTrue(f[0]["outside_window"])
        self.assertIn("outside the case window", warn[0])

    def test_missing_required_column_exits(self):
        with self.assertRaises(SystemExit):
            self.load([["usb_exfil", "2015-03-24 13:58:00"]], header=["Tag Name", "Date/Time"])

    def test_iso_z_timestamp_accepted(self):
        f, _, _ = self.load([["usb_exfil", "2015-03-24T13:58:00Z", "LNK", "PC", "", ""]])
        self.assertEqual(len(f), 1)

    # ---- ground-truth scoring
    def test_truth_scoring_counts(self):
        rows = [["usb_exfil", "2015-03-24 14:02:00", "LNK", "PC", "", ""],      # GT11 hit
                ["cloud_exfil", "2015-03-24 17:10:00", "Web History", "PC", "", ""]]  # no event -> FP
        f, _, _ = self.load(rows)
        r = L.score_against_truth(f, os.path.join(HERE, "data", "nist_ground_truth.csv"), 15, EDT)
        self.assertEqual((r["true_positive_findings"], r["false_positive_findings"], r["events_found"]), (1, 1, 1))
        self.assertEqual(r["truth_events"], 17)

    def test_outside_window_is_false_positive(self):
        f, _, _ = self.load([["usb_exfil", "2015-03-24 15:00:00", "LNK", "PC", "", ""]])  # 11:00 local, GT11 is 10:02
        r = L.score_against_truth(f, os.path.join(HERE, "data", "nist_ground_truth.csv"), 15, EDT)
        self.assertEqual(r["false_positive_findings"], 1)

    # ---- end to end
    def test_end_to_end_outputs(self):
        out = tempfile.mkdtemp()
        L.main([os.path.join(HERE, "data", "demo_replay_findings.csv"), "--out", out,
                "--truth", os.path.join(HERE, "data", "nist_ground_truth.csv")])
        for name in ("navigator_layer.json", "timeline.csv", "evidence_report.csv",
                     "rejected_rows.csv", "report.html", "run_manifest.json", "truth_score.json"):
            self.assertTrue(os.path.exists(os.path.join(out, name)), name)
        layer = json.load(open(os.path.join(out, "navigator_layer.json")))
        self.assertEqual(layer["domain"], "enterprise-attack")
        self.assertEqual(len(layer["techniques"]), 10)


if __name__ == "__main__":
    unittest.main(verbosity=2)
