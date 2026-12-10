#!/usr/bin/env python3
"""
tsk_collect.py v1.0  -  disk images -> tagged findings CSV for leak2attack.py (no Autopsy needed)

Author : Nate Paige, COMP 424, CSU Channel Islands, Fall 2026
Needs  : The Sleuth Kit on PATH (mmls, fls, icat)   ->  brew install sleuthkit
         optional: python-registry for USB + network-share registry artifacts
                   ->  pip3 install python-registry

What it does, per image (read-only; Sleuth Kit never writes to the image):
  1. md5 of the image file, to compare with NIST's published hash
  2. mmls -> find the file-system partitions
  3. fls -r -m -> full file listing with timestamps, deleted files included
  4. rules on that listing + small parsers (LNK, Recycle Bin $I, Google Drive
     sync_log, registry, file signatures) -> candidate findings with a tag
Output : findings CSV in the format leak2attack.py reads, plus collect_log.txt
         listing every command run (so the run can be repeated).

The tags are CANDIDATES. Open the CSV, delete rows you disagree with, and set
the Review column to "confirmed" on rows you checked. You defend the findings,
not the script.

Usage:
  python3 tsk_collect.py --pc pc.E01 --usb rm2.dd --cd rm3.E01 \
      --authorized-usb "Authorized USB" --out tsk_findings.csv
"""

import argparse
import csv
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from collections import defaultdict
from datetime import datetime, timedelta, timezone

VERSION = "1.0"
EPOCH_FT = 116444736000000000
LOG = []

SIGNATURES = {               # extension -> accepted magic prefixes
    ".jpg": [b"\xff\xd8\xff"], ".jpeg": [b"\xff\xd8\xff"], ".png": [b"\x89PNG"],
    ".gif": [b"GIF8"], ".bmp": [b"BM"], ".pdf": [b"%PDF"],
    ".docx": [b"PK\x03\x04"], ".xlsx": [b"PK\x03\x04"], ".pptx": [b"PK\x03\x04"], ".zip": [b"PK\x03\x04"],
    ".doc": [b"\xd0\xcf\x11\xe0"], ".xls": [b"\xd0\xcf\x11\xe0"], ".ppt": [b"\xd0\xcf\x11\xe0"],
    ".exe": [b"MZ"], ".dll": [b"MZ"],
}
MAGIC_NAMES = [(b"PK\x03\x04", "ZIP/Office (PK)"), (b"\xd0\xcf\x11\xe0", "OLE Office"), (b"%PDF", "PDF"),
               (b"\xff\xd8\xff", "JPEG"), (b"\x89PNG", "PNG"), (b"GIF8", "GIF"), (b"MZ", "Windows EXE")]
WIPERS = ("eraser", "eraserl", "ccleaner", "ccleaner64", "sdelete", "sdelete64", "bleachbit", "cipher")


# ---------------------------------------------------------------- shell helpers
def run(cmd, binary=False, check=True):
    LOG.append(" ".join(f'"{c}"' if " " in c else c for c in cmd))
    p = subprocess.run(cmd, capture_output=True)
    if check and p.returncode != 0:
        raise RuntimeError(f"{cmd[0]} failed: {p.stderr.decode(errors='replace').strip()[:300]}")
    return p.stdout if binary else p.stdout.decode("utf-8", errors="replace")


def need_tools():
    missing = [t for t in ("mmls", "fls", "icat") if shutil.which(t) is None]
    if missing:
        raise SystemExit(f"[error] Sleuth Kit not found ({', '.join(missing)}). "
                         f"Mac: brew install sleuthkit   Windows: download from sleuthkit.org")


def md5_file(path):
    h = hashlib.md5()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest().upper()


def ft_to_dt(ft):
    if not ft or ft < EPOCH_FT:
        return None
    return datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=(ft - EPOCH_FT) // 10)


def epoch_to_dt(s):
    try:
        s = int(s)
    except (TypeError, ValueError):
        return None
    return datetime.fromtimestamp(s, tz=timezone.utc) if s > 0 else None


# ---------------------------------------------------------------- Sleuth Kit layer
def partitions(img):
    """Return list of (offset_sectors, description). Falls back to [(0, 'whole image')]."""
    try:
        out = run(["mmls", img])
    except RuntimeError:
        return [(0, "no partition table (whole image)")]
    parts = []
    for line in out.splitlines():
        m = re.match(r"\s*\d+:\s+\S+\s+(\d+)\s+(\d+)\s+(\d+)\s+(.*)", line)
        if not m:
            continue
        start, length, desc = int(m.group(1)), int(m.group(3)), m.group(4).strip()
        if re.search(r"unallocated|primary table|safety table|extended|meta", desc, re.I) or length < 2048:
            continue
        parts.append((start, desc))
    return parts or [(0, "whole image")]


def listing(img, offset, zone):
    """fls body-file listing -> list of dicts."""
    cmd = ["fls", "-r", "-m", "/", "-z", zone]
    if offset:
        cmd += ["-o", str(offset)]
    try:
        out = run(cmd + [img])
    except RuntimeError as e:
        print(f"  [skip] {e}")
        return []
    rows = []
    for line in out.splitlines():
        f = line.split("|")
        if len(f) < 11:
            continue
        name = "|".join(f[1:-9])
        inode, mode = f[-9], f[-8]
        deleted = "(deleted" in name
        clean = re.sub(r" \(deleted(-realloc)?\)$", "", name)
        if clean.endswith("/.") or clean.endswith("/.."):
            continue
        rows.append({"path": clean, "lower": clean.lower().replace("\\", "/"), "inode": inode,
                     "is_dir": mode.startswith("d"), "deleted": deleted, "size": int(f[-5] or 0),
                     "atime": epoch_to_dt(f[-4]), "mtime": epoch_to_dt(f[-3]),
                     "ctime": epoch_to_dt(f[-2]), "crtime": epoch_to_dt(f[-1])})
    return rows


def read_file(img, offset, inode, limit=None):
    cmd = ["icat"] + (["-o", str(offset)] if offset else []) + [img, inode]
    LOG.append(" ".join(cmd) + (f"  (first {limit} bytes)" if limit else ""))
    if limit:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        data = p.stdout.read(limit)
        p.kill(); p.wait()
        return data
    return subprocess.run(cmd, capture_output=True).stdout


def best_time(r):
    return r["crtime"] or r["mtime"] or r["ctime"]


# ---------------------------------------------------------------- artifact parsers
def parse_lnk(data):
    """Minimal MS-SHLLINK parser: target path, drive type, volume label, network share."""
    if len(data) < 0x4C or struct.unpack_from("<I", data, 0)[0] != 0x4C:
        return None
    flags = struct.unpack_from("<I", data, 0x14)[0]
    pos = 0x4C
    if flags & 0x1:
        pos += 2 + struct.unpack_from("<H", data, pos)[0]
    info = {"target": "", "drive_type": None, "label": "", "serial": "", "net": ""}
    if not flags & 0x2 or pos + 0x1C > len(data):
        return info
    li = pos
    _, hdr, li_flags, vol_off, base_off, cnrl_off, _suffix = struct.unpack_from("<7I", data, li)

    def cstr(at):
        end = data.find(b"\x00", at)
        return data[at:end if end != -1 else len(data)].decode("latin-1", errors="replace")

    if li_flags & 0x1 and vol_off:
        v = li + vol_off
        _, dtype, serial, label_off = struct.unpack_from("<4I", data, v)
        info["drive_type"] = dtype
        info["serial"] = f"{serial:08X}"
        if label_off and label_off != 0x14:
            info["label"] = cstr(v + label_off)
        info["target"] = cstr(li + base_off) if base_off else ""
    if li_flags & 0x2 and cnrl_off:
        c = li + cnrl_off
        net_off = struct.unpack_from("<I", data, c + 8)[0]
        info["net"] = cstr(c + net_off)
        info["target"] = info["target"] or info["net"]
    return info


def parse_recycle_i(data):
    """Windows $I file -> (deleted_at, original_path)."""
    if len(data) < 28:
        return None
    version = struct.unpack_from("<q", data, 0)[0]
    ft = struct.unpack_from("<Q", data, 16)[0]
    if version == 1:
        path = data[24:24 + 520].decode("utf-16-le", errors="replace")
    elif version == 2:
        n = struct.unpack_from("<I", data, 24)[0]
        path = data[28:28 + n * 2].decode("utf-16-le", errors="replace")
    else:
        return None
    return ft_to_dt(ft), path.split("\x00")[0]


def magic_name(head):
    for sig, name in MAGIC_NAMES:
        if head.startswith(sig):
            return name
    return head[:4].hex(" ").upper() or "empty"


# ---------------------------------------------------------------- collectors
class Collector:
    def __init__(self, a):
        self.a = a
        self.rows = []
        self.notes = []
        self.auth = [s.lower() for s in a.authorized_usb]
        self.usb = {}          # serial -> (tag, label, friendly name, authorized)
        self.guid_serial = {}  # volume GUID -> serial

    def add(self, tag, when, artifact, source, item, comment):
        if when is None:
            return
        self.rows.append({"tag": tag, "time": when, "artifact": artifact, "source": source,
                          "item": item, "comment": comment})

    # --- shared: file signature mismatch
    def signatures(self, img, off, files, source, when="ctime"):
        checked = hits = 0
        for r in files:
            if r["is_dir"] or r["size"] < 8:
                continue
            ext = os.path.splitext(r["lower"])[1]
            if ext not in SIGNATURES or "/windows/" in r["lower"] or "/program files" in r["lower"] or "/appdata/" in r["lower"]:
                continue
            if checked >= self.a.max_sig:
                self.notes.append(f"{source}: signature check stopped at --max-sig {self.a.max_sig}")
                break
            checked += 1
            head = read_file(img, off, r["inode"], limit=8)
            if head and not any(head.startswith(s) for s in SIGNATURES[ext]):
                hits += 1
                self.add("ext_masquerade", r[when] or r["ctime"] or r["mtime"], "File Signature Mismatch", source,
                         r["path"], f"named {ext} but starts with {magic_name(head)}")
        self.notes.append(f"{source}: signature-checked {checked} files, {hits} mismatches")

    # --- PC image
    def pc(self, img):
        for off, desc in partitions(img):
            files = listing(img, off, self.a.zone)
            if not any(r["lower"].startswith("/windows/system32") for r in files):
                self.notes.append(f"PC partition @{off} ({desc}): no /Windows folder, skipped")
                continue
            self.notes.append(f"PC partition @{off} ({desc}): {len(files)} entries")
            by_path = {r["lower"]: r for r in files}
            for r in files:
                p = r["lower"]
                name = p.rsplit("/", 1)[-1]
                # Prefetch: anti-forensic tools were executed
                if p.startswith("/windows/prefetch/") and name.endswith(".pf") and name.split(".")[0] in WIPERS:
                    self.add("file_wipe", r["mtime"], "Prefetch", "PC", r["path"],
                             f"{name.split('-')[0]} executed (last run)")
                # Recycle Bin $I records
                elif re.match(r"/\$recycle\.bin/[^/]+/\$i", p) and not r["is_dir"]:
                    rec = parse_recycle_i(read_file(img, off, r["inode"]))
                    if rec:
                        self.add("file_wipe", rec[0], "Recycle Bin $I", "PC", rec[1],
                                 "sent to Recycle Bin" + (" ($I itself deleted: bin emptied)" if r["deleted"] else ""))
                # CD burn staging folder
                elif "/appdata/local/microsoft/windows/burn/burn/" in p and not r["is_dir"]:
                    self.add("cd_exfil", best_time(r), "CD Burn Staging", "PC", r["path"],
                             "file staged for CD burning" + (" (deleted)" if r["deleted"] else ""))
                # Google Drive
                elif p.endswith("/google/drive/sync_log.log") or p.endswith("/google/drive/user_default/sync_log.log"):
                    self.gdrive_log(img, off, r)
                elif "/google drive/" in p and not r["is_dir"]:
                    self.add("cloud_exfil", r["crtime"] or r["mtime"], "Google Drive Folder", "PC", r["path"],
                             "file placed in Google Drive sync folder" + (" (deleted)" if r["deleted"] else ""))
                # LNK shortcuts in Recent
                elif name.endswith(".lnk") and ("/microsoft/windows/recent/" in p or "/microsoft/office/recent/" in p):
                    self.lnk(img, off, r)
                # user-deleted files on the Desktop
                elif re.match(r"/users/[^/]+/desktop/", p) and r["deleted"] and not r["is_dir"]:
                    self.add("file_wipe", r["ctime"] or r["mtime"], "Deleted File (PC)", "PC", r["path"],
                             "deleted, not in Recycle Bin; time = last MFT change")
                # folders created on the Desktop (staging)
                elif re.match(r"/users/[^/]+/desktop/[^/]+$", p) and r["is_dir"]:
                    self.add("staging", r["crtime"], "Folder Created (Desktop)", "PC", r["path"],
                             "new folder on Desktop" + (" (deleted)" if r["deleted"] else ""))
            self.registry(img, off, by_path)
            self.signatures(img, off, [r for r in files if r["lower"].startswith("/users/")], "PC")

    def lnk(self, img, off, r):
        info = parse_lnk(read_file(img, off, r["inode"], limit=4096))
        if not info:
            return
        tgt = info["target"] or r["path"]
        if info["net"] or tgt.startswith("\\\\"):
            self.add("share_collect", r["mtime"], "Recent Documents (LNK)", "PC", tgt,
                     f"opened from network share {info['net']}".strip())
        elif info["drive_type"] == 2 or (info["drive_type"] == 3 and re.match(r"[D-Zd-z]:", tgt)):
            tag = "removable_collect"
            self.add(tag, r["mtime"], "Recent Documents (LNK)", "PC", tgt,
                     f"opened from {'removable' if info['drive_type'] == 2 else 'non-system'} volume '{info['label']}' serial {info['serial']}")
        elif info["drive_type"] == 5:
            self.add("cd_exfil", r["mtime"], "Recent Documents (LNK)", "PC", tgt,
                     f"opened from CD/DVD '{info['label']}'")

    def gdrive_log(self, img, off, r):
        text = read_file(img, off, r["inode"]).decode("utf-8", errors="replace")
        n = 0
        for line in text.splitlines():
            m = re.match(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:,\d+)?\s*([+-]\d{4})?", line)
            if not m or not re.search(r"upload|ADD|CREATE|LocalChange|DELETE", line):
                continue
            t = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")
            if m.group(2):
                sign = 1 if m.group(2)[0] == "+" else -1
                t = t.replace(tzinfo=timezone(sign * timedelta(hours=int(m.group(2)[1:3]), minutes=int(m.group(2)[3:]))))
            else:
                t = t.replace(tzinfo=timezone.utc)
            is_delete = "DELETE" in line.upper()
            self.add("file_wipe" if is_delete else "cloud_exfil", t.astimezone(timezone.utc),
                     "Google Drive sync_log", "PC", r["path"], line.strip()[:160])
            n += 1
        self.notes.append(f"Google Drive sync_log: {n} upload/delete lines")

    def registry(self, img, off, by_path):
        try:
            from Registry import Registry
        except ImportError:
            self.notes.append("registry skipped: run 'pip3 install python-registry' for USB + share artifacts")
            return
        tmp = tempfile.mkdtemp(prefix="hives_")

        def hive(path):
            r = by_path.get(path)
            if not r:
                return None
            out = os.path.join(tmp, path.strip("/").replace("/", "_"))
            with open(out, "wb") as f:
                f.write(read_file(img, off, r["inode"]))
            try:
                return Registry.Registry(out)
            except Exception as e:
                self.notes.append(f"could not parse {path}: {e}")
                return None

        labels = {}
        sw = hive("/windows/system32/config/software")
        if sw:
            try:
                for k in sw.open("Microsoft\\Windows Portable Devices\\Devices").subkeys():
                    try:
                        labels[k.name().upper()] = k.value("FriendlyName").value()
                    except Exception:
                        pass
            except Exception:
                pass
        sysh = hive("/windows/system32/config/system")
        if sysh:
            try:
                cur = sysh.open("Select").value("Current").value()
                for dev in sysh.open(f"ControlSet{cur:03d}\\Enum\\USBSTOR").subkeys():
                    for inst in dev.subkeys():
                        serial = inst.name().split("&")[0]
                        label = next((v for k, v in labels.items() if serial.upper() in k), "")
                        try:
                            friendly = inst.value("FriendlyName").value()
                        except Exception:
                            friendly = dev.name()
                        authorized = any(x in (serial.lower(), label.lower()) or (x and x in label.lower()) for x in self.auth)
                        tag = "removable_collect" if authorized else "usb_exfil"
                        self.usb[serial.upper()] = (tag, label, friendly, authorized)
                        self.add(tag, inst.timestamp().replace(tzinfo=timezone.utc), "USB Device (USBSTOR)", "PC",
                                 f"{friendly} serial {serial}",
                                 f"volume label '{label}' · {'on' if authorized else 'NOT on'} --authorized-usb list · time = key last write")
            except Exception as e:
                self.notes.append(f"USBSTOR not read: {e}")
            try:   # Enum\USB\VID_xxxx&PID_xxxx\<serial>: last write is close to the last plug-in
                for dev in sysh.open(f"ControlSet{cur:03d}\\Enum\\USB").subkeys():
                    for inst in dev.subkeys():
                        hit = self.usb.get(inst.name().upper())
                        if hit:
                            tag, label, friendly, authorized = hit
                            self.add(tag, inst.timestamp().replace(tzinfo=timezone.utc), "USB Device (Enum USB)", "PC",
                                     f"{friendly} serial {inst.name()}", f"volume label '{label}' · time = key last write")
            except Exception:
                pass
            try:   # MountedDevices: volume GUID -> USB serial, used with NTUSER MountPoints2 below
                for v in sysh.open("MountedDevices").values():
                    m = re.match(r"\\\?\?\\Volume(\{[0-9a-fA-F-]+\})", v.name())
                    if not m:
                        continue
                    data = v.value()
                    text = data.decode("utf-16-le", errors="ignore") if isinstance(data, bytes) else str(data)
                    sm = re.search(r"USBSTOR#[^#]+#([^#&]+)&", text, re.I)
                    if sm:
                        self.guid_serial[m.group(1).lower()] = sm.group(1).upper()
            except Exception:
                pass
            self.notes.append(f"registry: {len(self.usb)} USB storage devices, {len(self.guid_serial)} USB volume GUIDs")
        for path in by_path:
            if re.match(r"/users/[^/]+/ntuser\.dat$", path) and by_path[path]["size"] > 0:
                nt = hive(path)
                if not nt:
                    continue
                try:
                    for k in nt.open("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2").subkeys():
                        serial = self.guid_serial.get(k.name().lower())
                        if serial and serial in self.usb:
                            tag, label, friendly, authorized = self.usb[serial]
                            self.add(tag, k.timestamp().replace(tzinfo=timezone.utc), "MountPoints2 (NTUSER)", "PC",
                                     f"{friendly} serial {serial}",
                                     f"user {path.split('/')[2]} mounted volume '{label}' · time = key last write")
                        if k.name().startswith("##"):
                            share = "\\\\" + k.name()[2:].replace("#", "\\")
                            self.add("share_collect", k.timestamp().replace(tzinfo=timezone.utc), "MountPoints2 (NTUSER)",
                                     "PC", share, f"user {path.split('/')[2]} connected network share")
                except Exception:
                    pass
                try:
                    for k in nt.open("Network").subkeys():
                        self.add("share_collect", k.timestamp().replace(tzinfo=timezone.utc), "Mapped Drive (NTUSER)",
                                 "PC", f"{k.name()}: {k.value('RemotePath').value()}", "mapped network drive letter")
                except Exception:
                    pass
        shutil.rmtree(tmp, ignore_errors=True)

    # --- removable media
    def media(self, img, kind):
        label = "USB" if kind == "usb" else "CD-R"
        tag = "usb_exfil" if kind == "usb" else "cd_exfil"
        src = f"{label} {os.path.basename(img)}"
        for off, desc in partitions(img):
            files = listing(img, off, self.a.zone)
            self.notes.append(f"{src} @{off} ({desc}): {len(files)} entries, "
                              f"{sum(r['deleted'] for r in files)} deleted")
            for r in files:
                if r["is_dir"] or r["lower"].startswith("/$") or r["size"] == 0:
                    continue
                self.add(tag, r["crtime"] or r["mtime"], f"File on {label}", src, r["path"],
                         f"{r['size']} bytes written to {label}" + (" (now deleted)" if r["deleted"] else ""))
            self.signatures(img, off, files, src, when="crtime")

    # --- grouping: one row per tag/artifact/folder/minute keeps the CSV readable
    def grouped(self):
        groups = defaultdict(list)
        for r in self.rows:
            folder = r["item"].replace("\\", "/").rsplit("/", 1)[0]
            key = (r["tag"], r["artifact"], r["source"], folder, r["time"].strftime("%Y-%m-%d %H:%M"))
            groups[key].append(r)
        out = []
        for (tag, art, src, folder, _), rs in groups.items():
            first = min(rs, key=lambda x: x["time"])
            item = first["item"] if len(rs) == 1 else f"{folder}/ ({len(rs)} items, e.g. {first['item'].rsplit('/', 1)[-1]})"
            out.append({**first, "item": item, "count": len(rs)})
        return sorted(out, key=lambda x: x["time"])


def main(argv=None):
    p = argparse.ArgumentParser(description="Sleuth Kit disk images -> tagged findings for leak2attack.py")
    p.add_argument("--pc", action="append", default=[], help="Windows PC image (.E01 or .dd)")
    p.add_argument("--usb", action="append", default=[], help="USB image")
    p.add_argument("--cd", action="append", default=[], help="CD/DVD image")
    p.add_argument("--authorized-usb", action="append", default=[], help="label or serial of a USB the company issued")
    p.add_argument("--zone", default="EST5EDT", help="suspect PC time zone, for FAT/CD timestamps (default EST5EDT)")
    p.add_argument("--start", default="2015-03-22", help="keep findings from this UTC date")
    p.add_argument("--end", default="2015-03-26", help="keep findings before this UTC date (exclusive)")
    p.add_argument("--all", action="store_true", help="keep findings from any date")
    p.add_argument("--max-sig", type=int, default=3000, help="max files to signature-check per image")
    p.add_argument("--no-hash", action="store_true", help="skip md5 of image files")
    p.add_argument("--out", default="tsk_findings.csv")
    a = p.parse_args(argv)
    if not (a.pc or a.usb or a.cd):
        p.error("give at least one image: --pc, --usb or --cd")
    need_tools()

    c = Collector(a)
    images = [(x, "pc") for x in a.pc] + [(x, "usb") for x in a.usb] + [(x, "cd") for x in a.cd]
    print(f"tsk_collect v{VERSION}")
    for img, kind in images:
        if not os.path.exists(img):
            raise SystemExit(f"[error] image not found: {img}")
        print(f"\n[{kind}] {img}")
        if not a.no_hash:
            h = md5_file(img)
            print(f"  md5 {h}  <- compare with NIST")
            c.notes.append(f"md5 {os.path.basename(img)} = {h}")
        c.pc(img) if kind == "pc" else c.media(img, kind)

    rows = c.grouped()
    start = datetime.fromisoformat(a.start).replace(tzinfo=timezone.utc)
    end = datetime.fromisoformat(a.end).replace(tzinfo=timezone.utc)
    kept = rows if a.all else [r for r in rows if start <= r["time"] < end]

    with open(a.out, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Tag Name", "Date/Time", "Artifact Type", "Data Source", "Source File", "Comment", "Review"])
        for r in kept:
            w.writerow([r["tag"], r["time"].strftime("%Y-%m-%d %H:%M:%S"), r["artifact"], r["source"],
                        r["item"], r["comment"], "auto"])
    log = os.path.splitext(a.out)[0] + "_collect_log.txt"
    with open(log, "w", encoding="utf-8") as f:
        f.write(f"tsk_collect v{VERSION} run {datetime.now(timezone.utc).isoformat(timespec='seconds')}\n\n")
        f.write("NOTES\n" + "\n".join(c.notes) + "\n\nCOMMANDS RUN\n" + "\n".join(LOG) + "\n")

    for n in c.notes:
        print(f"  {n}")
    counts = defaultdict(int)
    for r in kept:
        counts[r["tag"]] += 1
    print(f"\n  {len(c.rows)} raw hits -> {len(rows)} grouped rows -> {len(kept)} inside "
          f"{'all dates' if a.all else a.start + ' to ' + a.end}")
    dropped = defaultdict(int)
    for r in rows:
        if r not in kept:
            dropped[r["tag"]] += 1
    for t in sorted(set(counts) | set(dropped)):
        print(f"    {t:18} {counts.get(t, 0):3} kept   {dropped.get(t, 0):3} outside dates")
    print(f"\n  wrote {a.out} and {log}")
    print("  NEXT: open the CSV, delete rows you can't defend, mark the rest 'confirmed', then run\n"
          f"        python3 leak2attack.py {a.out} --truth data/nist_ground_truth.csv --out results_real")
    return 0


if __name__ == "__main__":
    sys.exit(main())
