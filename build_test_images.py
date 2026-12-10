#!/usr/bin/env python3
"""
Build two small FAT32 "known-answer" images that copy the NIST case pattern,
so tsk_collect.py can be tested without the real evidence.

  test_pc.img   fake Windows PC with LNK files, Recycle Bin $I, Prefetch,
                CD burn staging, Google Drive sync_log, a masqueraded file,
                a staging folder and deleted Desktop files
  test_usb.img  fake USB stick: project files copied, then deleted

Needs Linux or macOS with mtools, mkfs.fat (dosfstools) and libfaketime:
  Linux: apt install mtools dosfstools faketime
  Mac:   brew install mtools dosfstools libfaketime
Every time below is suspect-PC local time (EDT). Expected findings are in
tests/expected_tsk.csv.
"""
import os
import struct
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__))
EPOCH_FT = 116444736000000000


def sh(cmd, at=None):
    env = dict(os.environ, TZ="EST5EDT")
    if at:
        cmd = ["faketime", at] + cmd
    subprocess.run(cmd, check=True, env=env, capture_output=True)


def lnk(target="", label="", drive_type=3, net=""):
    """Smallest valid .lnk with a LinkInfo block (MS-SHLLINK)."""
    header = struct.pack("<I16sIIQQQIiIH10s", 0x4C, b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46",
                         0x2, 0x20, 0, 0, 0, 0, 0, 1, 0, b"\x00" * 10)
    hdr = 0x1C
    if net:
        cnrl_name = net.encode() + b"\x00"
        cnrl = struct.pack("<5I", 0x14 + len(cnrl_name), 0, 0x14, 0, 0x20000) + cnrl_name
        body_off = hdr
        info = struct.pack("<7I", 0, hdr, 0x2, 0, 0, body_off, body_off + len(cnrl)) + cnrl + b"\x00"
    else:
        vol = struct.pack("<4I", 0, drive_type, 0x2C2BD6E4, 0x10) + label.encode() + b"\x00"
        vol = struct.pack("<I", len(vol)) + vol[4:]
        base = target.encode() + b"\x00"
        info = struct.pack("<7I", 0, hdr, 0x1, hdr, hdr + len(vol), 0, hdr + len(vol) + len(base)) + vol + base + b"\x00"
    info = struct.pack("<I", len(info)) + info[4:]
    return header + info + b"\x00\x00\x00\x00"


def recycle_i(path, deleted_utc):
    ft = int((deleted_utc - datetime(1970, 1, 1, tzinfo=timezone.utc)).total_seconds() * 10_000_000) + EPOCH_FT
    p = path.encode("utf-16-le").ljust(520, b"\x00")
    return struct.pack("<qqQ", 1, 2048, ft) + p


def build(img, size_mb, files, deletes=()):
    os.makedirs(os.path.dirname(os.path.abspath(img)), exist_ok=True)
    if os.path.exists(img):
        os.remove(img)
    sh(["dd", "if=/dev/zero", f"of={img}", "bs=1M", f"count={size_mb}"])
    sh(["mkfs.fat", "-F", "32", img])
    with tempfile.TemporaryDirectory() as tmp:
        made = set()
        for path, data, at in files:
            parts = path.strip("/").split("/")
            for i in range(1, len(parts)):
                d = "/".join(parts[:i])
                if d not in made:
                    sh(["mmd", "-i", img, "::/" + d], at=at)
                    made.add(d)
            if data is None:            # a folder
                if path.strip("/") not in made:
                    sh(["mmd", "-i", img, "::" + path], at=at)
                    made.add(path.strip("/"))
                continue
            local = os.path.join(tmp, "f")
            with open(local, "wb") as f:
                f.write(data)
            sh(["mcopy", "-o", "-i", img, local, "::" + path], at=at)
        for path, at in deletes:
            sh(["mdel", "-i", img, "::" + path], at=at)


PK = b"PK\x03\x04" + b"\x14\x00" * 200
JPG = b"\xff\xd8\xff\xe0" + b"\x00" * 400
U = "/Users/informant"
pc_files = [
    ("/Windows/System32/config/README", b"placeholder", "2015-03-22 09:00:00"),
    (f"{U}/AppData/Roaming/Microsoft/Windows/Recent/secret_plan.docx.lnk",
     lnk("E:\\secret_plan.docx", "Authorized USB", 2), "2015-03-23 14:39:00"),
    (f"{U}/Desktop/landscape.jpg", PK, "2015-03-23 14:41:00"),
    (f"{U}/Desktop/holiday.jpg", JPG, "2015-03-23 14:41:30"),
    (f"{U}/AppData/Roaming/Microsoft/Windows/Recent/pricing.xlsx.lnk",
     lnk(net="\\\\10.11.11.128\\secured_drive"), "2015-03-23 16:29:00"),
    (f"{U}/Google Drive/happy_holiday.jpg", PK, "2015-03-23 16:32:00"),
    (f"{U}/AppData/Local/Google/Drive/sync_log.log",
     b"2015-03-23 16:32:10,120 -0400 INFO pid=2256 1828:LocalChange ADD local=happy_holiday.jpg upload ok\n"
     b"2015-03-23 16:35:00,000 -0400 INFO pid=2256 heartbeat\n"
     b"2015-03-23 16:42:05,500 -0400 INFO pid=2256 1828:LocalChange DELETE local=happy_holiday.jpg\n",
     "2015-03-23 16:42:10"),
    (f"{U}/Desktop/S data", None, "2015-03-24 09:50:00"),
    (f"{U}/Desktop/S data/design.docx", PK, "2015-03-24 10:05:00"),
    (f"{U}/AppData/Local/Microsoft/Windows/Burn/Burn/proposal.docx", PK, "2015-03-24 16:44:00"),
    ("/Windows/Prefetch/ERASERL.EXE-5A1B2C3D.pf", b"SCCA" + b"\x00" * 200, "2015-03-25 11:14:00"),
    ("/$Recycle.Bin/S-1-5-21-2425377081/$IR8K2Q1.zip",
     recycle_i("C:\\Users\\informant\\Desktop\\Download\\eraser_installer.zip",
               datetime(2015, 3, 25, 15, 15, tzinfo=timezone.utc)), "2015-03-25 11:15:00"),
]
pc_deletes = [(f"{U}/Desktop/S data/design.docx", "2015-03-24 10:07:00")]

usb_files = [(f"/{d}/{d}_{i}.docx", PK, f"2015-03-24 09:58:{10 + i:02d}") for d in ("design", "pricing") for i in range(3)]
usb_files.append(("/design/landscape.png", PK, "2015-03-24 09:59:00"))
usb_deletes = [(p, "2015-03-24 17:03:00") for p, _, _ in usb_files]

if __name__ == "__main__":
    build(os.path.join(OUT, "test_pc.img"), 64, pc_files, pc_deletes)
    build(os.path.join(OUT, "test_usb.img"), 40, usb_files, usb_deletes)
    print(f"built test_pc.img and test_usb.img in {OUT}")
