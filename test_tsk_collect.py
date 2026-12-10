"""Tests for tsk_collect.py. Run: python3 -m unittest -v test_tsk_collect
The end-to-end test needs Sleuth Kit, mtools, mkfs.fat and faketime; it is skipped if any is missing."""
import csv
import os
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "tests"))
import tsk_collect as T            # noqa: E402
import build_test_images as B      # noqa: E402


class TestParsers(unittest.TestCase):
    def test_lnk_removable(self):
        i = T.parse_lnk(B.lnk("E:\\secret_plan.docx", "Authorized USB", 2))
        self.assertEqual((i["drive_type"], i["label"], i["target"]), (2, "Authorized USB", "E:\\secret_plan.docx"))

    def test_lnk_network_share(self):
        i = T.parse_lnk(B.lnk(net="\\\\10.11.11.128\\secured_drive"))
        self.assertEqual(i["net"], "\\\\10.11.11.128\\secured_drive")

    def test_lnk_garbage_ignored(self):
        self.assertIsNone(T.parse_lnk(b"not a shortcut at all" * 5))

    def test_recycle_i(self):
        when = datetime(2015, 3, 25, 15, 15, tzinfo=timezone.utc)
        t, path = T.parse_recycle_i(B.recycle_i("C:\\Users\\x\\a.zip", when))
        self.assertEqual((t, path), (when, "C:\\Users\\x\\a.zip"))

    def test_magic_names(self):
        self.assertEqual(T.magic_name(b"PK\x03\x04abcd"), "ZIP/Office (PK)")
        self.assertEqual(T.magic_name(b"\x00\x01\x02\x03"), "00 01 02 03")

    def test_filetime(self):
        self.assertEqual(T.ft_to_dt(116444736000000000 + 10_000_000), datetime(1970, 1, 1, 0, 0, 1, tzinfo=timezone.utc))
        self.assertIsNone(T.ft_to_dt(0))


TOOLS = all(shutil.which(t) for t in ("fls", "icat", "mmls", "mcopy", "mkfs.fat", "faketime"))


@unittest.skipUnless(TOOLS, "needs sleuthkit, mtools, dosfstools and faketime")
class TestKnownAnswerImage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        B.build(os.path.join(cls.tmp, "pc.img"), 64, B.pc_files, B.pc_deletes)
        B.build(os.path.join(cls.tmp, "usb.img"), 40, B.usb_files, B.usb_deletes)
        cls.out = os.path.join(cls.tmp, "f.csv")
        T.main(["--pc", os.path.join(cls.tmp, "pc.img"), "--usb", os.path.join(cls.tmp, "usb.img"),
                "--authorized-usb", "Authorized USB", "--no-hash", "--out", cls.out])
        with open(cls.out, newline="") as f:
            cls.rows = list(csv.DictReader(f))
        cls.tags = {r["Tag Name"] for r in cls.rows}

    def test_every_planted_artifact_found(self):
        for tag in ("removable_collect", "share_collect", "cloud_exfil", "staging", "usb_exfil",
                    "cd_exfil", "file_wipe", "ext_masquerade"):
            self.assertIn(tag, self.tags)

    def test_fat_time_converted_with_zone(self):
        # Eraser prefetch written 11:14 EDT -> 15:14 UTC
        pf = [r for r in self.rows if r["Artifact Type"] == "Prefetch"][0]
        self.assertEqual(pf["Date/Time"], "2015-03-25 15:14:00")

    def test_masquerade_on_usb(self):
        self.assertTrue(any(r["Tag Name"] == "ext_masquerade" and r["Source File"].endswith("landscape.png")
                            for r in self.rows))

    def test_real_jpg_not_flagged(self):
        self.assertFalse(any("holiday.jpg" in r["Source File"] and r["Tag Name"] == "ext_masquerade"
                             and "happy" not in r["Source File"] for r in self.rows))

    def test_drive_delete_logged(self):
        self.assertTrue(any(r["Artifact Type"] == "Google Drive sync_log" and r["Tag Name"] == "file_wipe"
                            for r in self.rows))


if __name__ == "__main__":
    unittest.main(verbosity=2)
