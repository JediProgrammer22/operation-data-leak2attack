#!/usr/bin/env python3
"""
leak2attack.py v1.0  -  Autopsy tagged results -> MITRE ATT&CK evidence package

Author : Nate Paige, COMP 424, CSU Channel Islands, Fall 2026
Case   : NIST CFReDS Data Leakage Case
Needs  : Python 3.9+ standard library only (no pip installs, runs in an offline VM)

Input  : CSV from tsk_collect.py or an Autopsy "Tagged Results" export (any CSV with a tag,
         a UTC timestamp and an artifact/source column)
Output : <out>/navigator_layer.json   ATT&CK Navigator heatmap layer
         <out>/timeline.csv            every finding, sorted, in case-local time
         <out>/evidence_report.csv     one row per technique: sources, score, PASS/FLAG
         <out>/rejected_rows.csv       rows the tool refused, with the reason
         <out>/report.html             offline heatmap + timeline (no internet needed)
         <out>/run_manifest.json       SHA-256 of every input and output file
Optional: --truth nist_ground_truth.csv  scores findings against the NIST answer key
          (precision, recall, F1, missed events)

Usage  : python leak2attack.py findings.csv
         python leak2attack.py findings.csv --truth nist_ground_truth.csv --out results
"""

import argparse
import csv
import hashlib
import html
import json
import os
import sys
import unicodedata
from collections import defaultdict
from datetime import datetime, timedelta, timezone

VERSION = "1.0"
MIN_SOURCES = 2                      # corroboration rule from the evaluation plan
CASE_START = datetime(2015, 3, 22, tzinfo=timezone.utc)
CASE_END = datetime(2015, 3, 26, 6, 0, tzinfo=timezone.utc)
MAX_CELL = 2000                      # longer cells are truncated in outputs
FORMULA_CHARS = ("=", "+", "-", "@", "\t", "\r")

# Autopsy versions and analysts name columns differently. First match wins.
COLUMN_ALIASES = {
    "tag":         ["tag", "tag name", "tags", "tag_name"],
    "time":        ["time", "date/time", "date time", "timestamp", "datetime", "time (utc)", "date/time (utc)"],
    "source":      ["source", "artifact type", "result type", "source type", "artifact", "artifact_type"],
    "item":        ["item", "source file", "path", "file", "name", "file path"],
    "data_source": ["data source", "data_source", "image", "device"],
    "comment":     ["comment", "comments", "description", "note", "notes"],
}


# ---------------------------------------------------------------- helpers
def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(65536), b""):
            h.update(block)
    return h.hexdigest()


def safe_cell(value):
    """Block CSV/formula injection when outputs are opened in Excel or Sheets."""
    value = "" if value is None else str(value)
    value = value.replace("\x00", "")
    if len(value) > MAX_CELL:
        value = value[:MAX_CELL] + "...[truncated]"
    if value.startswith(FORMULA_CHARS):
        value = "'" + value
    return value


def normalize_tag(raw):
    """Lower-case and trim. Non-ASCII look-alikes are NOT folded, so a
    homoglyph tag (Cyrillic 'а' in 'usb_exfil') stays unknown and gets reported."""
    tag = unicodedata.normalize("NFC", (raw or "")).strip().lower().replace(" ", "_").replace("-", "_")
    return tag


def parse_utc(raw):
    """Parse an Autopsy-style timestamp that is in UTC. Returns aware datetime or raises ValueError."""
    s = (raw or "").strip()
    if not s:
        raise ValueError("empty timestamp")
    for suffix in (" UTC", " GMT", "Z"):
        if s.upper().endswith(suffix):
            s = s[: -len(suffix)].strip()
    if s.endswith("+00:00"):
        s = s[:-6]
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M",
                "%Y-%m-%dT%H:%M", "%m/%d/%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    raise ValueError(f"unreadable timestamp '{raw}' (expected UTC like 2015-03-24 13:58:00)")


def get_local_tz(name, offset_hours):
    if offset_hours is not None:
        return timezone(timedelta(hours=offset_hours)), f"UTC{offset_hours:+g}"
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(name), name
    except Exception:
        # Windows without the tzdata package: the whole case falls inside EDT (UTC-4)
        print(f"[warn] time zone '{name}' not available, using fixed UTC-4 (EDT)", file=sys.stderr)
        return timezone(timedelta(hours=-4)), "UTC-4 (EDT fallback)"


def map_columns(header):
    lowered = {h.strip().lower(): h for h in header if h is not None}
    mapping = {}
    for field, aliases in COLUMN_ALIASES.items():
        for a in aliases:
            if a in lowered:
                mapping[field] = lowered[a]
                break
    return mapping


# ---------------------------------------------------------------- core
def load_tags(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    tags = data["tags"] if "tags" in data else data
    return {normalize_tag(k): v for k, v in tags.items() if not k.startswith("_")}


def load_findings(path, lookup, local_tz):
    """Read the CSV. Every row ends up either in `findings` or in `rejected` with a reason."""
    findings, rejected, warnings = [], [], []
    seen_rows = set()
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames:
            raise SystemExit("[error] input CSV has no header row")
        cols = map_columns(reader.fieldnames)
        missing = [c for c in ("tag", "time", "source") if c not in cols]
        if missing:
            raise SystemExit(f"[error] input CSV is missing required column(s): {', '.join(missing)}. "
                             f"Found: {', '.join(reader.fieldnames)}")
        for line_no, row in enumerate(reader, start=2):
            get = lambda k: (row.get(cols[k]) or "").strip() if k in cols else ""
            raw_tag, raw_time, src = get("tag"), get("time"), get("source")
            base = {"line": line_no, "tag": raw_tag, "time_raw": raw_time, "source": src,
                    "item": get("item"), "data_source": get("data_source"), "comment": get("comment")}

            if not raw_tag:
                rejected.append({**base, "reason": "empty tag"}); continue
            tag = normalize_tag(raw_tag)
            entry = lookup.get(tag)
            if entry is None:
                why = "unknown tag (not in tags.json)"
                if any(ord(c) > 127 for c in raw_tag):
                    why = "unknown tag: contains non-ASCII characters (possible look-alike)"
                rejected.append({**base, "reason": why}); continue
            if not src:
                rejected.append({**base, "reason": "no artifact/source given, cannot corroborate"}); continue
            try:
                t_utc = parse_utc(raw_time)
            except ValueError as e:
                rejected.append({**base, "reason": str(e)}); continue

            key = (tag, t_utc, src.lower(), base["item"].lower())
            if key in seen_rows:
                rejected.append({**base, "reason": "exact duplicate row"}); continue
            seen_rows.add(key)

            outside = not (CASE_START <= t_utc <= CASE_END)
            if outside:
                warnings.append(f"line {line_no}: {raw_time} is outside the case window "
                                f"(Mar 22-25 2015). Kept, but check for clock or timestamp tampering.")
            findings.append({**base, "tag": tag, "id": entry["id"], "technique": entry["name"],
                             "tactic": entry["tactic"], "time_utc": t_utc,
                             "time_local": t_utc.astimezone(local_tz), "outside_window": outside})
    return findings, rejected, warnings


def score_techniques(findings, lookup):
    sources, items, first, last = defaultdict(set), defaultdict(int), {}, {}
    for r in findings:
        tid = r["id"]
        sources[tid].add(r["source"].strip().lower())   # set(): repeats of one source count once
        items[tid] += 1
        first[tid] = min(first.get(tid, r["time_local"]), r["time_local"])
        last[tid] = max(last.get(tid, r["time_local"]), r["time_local"])
    by_id = {v["id"]: v for v in lookup.values()}
    rows = []
    for tid, entry in sorted(by_id.items()):
        score = len(sources.get(tid, ()))
        status = "PASS" if score >= MIN_SOURCES else ("FLAG" if score == 1 else "NOT FOUND")
        rows.append({"id": tid, "technique": entry["name"], "tactic": entry["tactic"],
                     "findings": items.get(tid, 0), "score": score, "status": status,
                     "sources": sorted(sources.get(tid, ())),
                     "first": first.get(tid), "last": last.get(tid)})
    return rows


def score_against_truth(findings, truth_path, window_min, local_tz):
    """Event-level matching: a finding is a true positive if it has the same ATT&CK
    ID as an unmatched answer-key event and falls within +/- window minutes of it."""
    truth = []
    with open(truth_path, newline="", encoding="utf-8-sig") as f:
        for r in csv.DictReader(f):
            t = datetime.strptime(r["local_time"].strip(), "%Y-%m-%d %H:%M").replace(tzinfo=local_tz)
            truth.append({"event": r["event_id"], "id": r["attack_id"].strip(), "time": t,
                          "what": r["description"], "matched_by": None})
    window = timedelta(minutes=window_min)
    tp, fp = [], []
    for f_ in sorted(findings, key=lambda x: x["time_local"]):
        best, best_gap = None, None
        for ev in truth:
            if ev["id"] != f_["id"]:
                continue
            gap = abs(ev["time"] - f_["time_local"])
            if gap <= window and (best_gap is None or gap < best_gap):
                best, best_gap = ev, gap
        if best is None:
            fp.append(f_)
        else:
            tp.append(f_)
            if best["matched_by"] is None:
                best["matched_by"] = f_["line"]
    hit_events = [e for e in truth if e["matched_by"] is not None]
    missed = [e for e in truth if e["matched_by"] is None]
    precision = len(tp) / len(findings) if findings else 0.0
    recall = len(hit_events) / len(truth) if truth else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"truth_events": len(truth), "events_found": len(hit_events), "findings": len(findings),
            "true_positive_findings": len(tp), "false_positive_findings": len(fp),
            "false_negative_events": len(missed), "precision": round(precision, 3),
            "recall": round(recall, 3), "f1": round(f1, 3),
            "missed": [{"event": e["event"], "id": e["id"], "time": e["time"].strftime("%Y-%m-%d %H:%M"),
                        "what": e["what"]} for e in missed],
            "false_positives": [{"line": x["line"], "id": x["id"],
                                 "time": x["time_local"].strftime("%Y-%m-%d %H:%M"),
                                 "item": x["item"]} for x in fp]}


# ---------------------------------------------------------------- writers
def write_layer(path, tech_rows, case_name):
    techniques = []
    for t in tech_rows:
        if t["score"] == 0:
            continue
        techniques.append({
            "techniqueID": t["id"], "tactic": t["tactic"], "score": t["score"], "enabled": True,
            "comment": f"{t['status']}: {t['score']} independent source(s): {', '.join(t['sources'])}",
            "metadata": [{"name": "findings", "value": str(t["findings"])},
                         {"name": "first seen", "value": t["first"].strftime("%Y-%m-%d %H:%M")},
                         {"name": "last seen", "value": t["last"].strftime("%Y-%m-%d %H:%M")}],
            "showSubtechniques": True})
    max_score = max([t["score"] for t in tech_rows] + [MIN_SOURCES])
    layer = {
        "name": f"{case_name} - leak2attack v{VERSION}",
        "versions": {"layer": "4.5", "navigator": "5.1.0", "attack": "16"},
        "domain": "enterprise-attack",
        "description": "Techniques observed in disk evidence. Score = number of independent "
                       "artifact sources. 1 = needs more proof, 2+ = corroborated.",
        "sorting": 3, "hideDisabled": False,
        "layout": {"layout": "side", "showID": True, "showName": True},
        "gradient": {"colors": ["#ffe766", "#8ec843", "#2e7d32"], "minValue": 1, "maxValue": max_score},
        "legendItems": [{"label": "1 source: FLAG", "color": "#ffe766"},
                        {"label": f"{MIN_SOURCES}+ sources: PASS", "color": "#2e7d32"}],
        "techniques": techniques,
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(layer, f, indent=2)


def write_csv(path, header, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(header)
        for r in rows:
            w.writerow([safe_cell(c) for c in r])


def write_html(path, case_name, tech_rows, findings, truth_result, tz_label):
    tactics = ["collection", "defense-evasion", "exfiltration"]
    color = {"PASS": "#2e7d32", "FLAG": "#b8a200", "NOT FOUND": "#333"}
    cols = []
    for tac in tactics:
        cells = "".join(
            f'<div class="cell" style="background:{color[t["status"]]}">'
            f'<b>{html.escape(t["id"])}</b><br>{html.escape(t["technique"])}'
            f'<br><span>{t["status"]} · score {t["score"]}</span></div>'
            for t in tech_rows if t["tactic"] == tac)
        cols.append(f'<div class="col"><h3>{tac.replace("-", " ").upper()}</h3>{cells}</div>')
    rows = "".join(
        f"<tr><td>{r['time_local'].strftime('%m-%d %H:%M')}</td><td>{html.escape(r['id'])}</td>"
        f"<td>{html.escape(r['technique'])}</td><td>{html.escape(r['source'])}</td>"
        f"<td>{html.escape(r['item'])}</td></tr>"
        for r in sorted(findings, key=lambda x: x["time_local"]))
    truth_html = ""
    if truth_result:
        tr = truth_result
        missed = "".join(f"<li>{html.escape(m['event'])} {m['time']} {html.escape(m['id'])}: "
                         f"{html.escape(m['what'])}</li>" for m in tr["missed"]) or "<li>none</li>"
        truth_html = (f"<h2>Scored against NIST answer key</h2><p class='kpi'>"
                      f"precision {tr['precision']:.2f} · recall {tr['recall']:.2f} · F1 {tr['f1']:.2f} · "
                      f"{tr['events_found']}/{tr['truth_events']} events found · "
                      f"false positives: {tr['false_positive_findings']}</p><h3>Missed events</h3><ul>{missed}</ul>")
    doc = f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>{html.escape(case_name)}</title>
<style>body{{background:#0a0a0a;color:#e6e6e6;font-family:Consolas,Menlo,monospace;margin:32px}}
h1,h2,h3{{color:#4ade80}} .grid{{display:flex;gap:16px}} .col{{flex:1}}
.cell{{padding:10px;margin:6px 0;border-radius:4px;color:#fff;font-size:13px}} .cell span{{opacity:.85}}
table{{border-collapse:collapse;width:100%;font-size:13px}} td{{border-bottom:1px solid #222;padding:4px 8px}}
.kpi{{font-size:18px;color:#fff}}</style></head><body>
<h1>$ leak2attack v{VERSION} · {html.escape(case_name)}</h1>
<p>Times shown in {html.escape(tz_label)}. Green = {MIN_SOURCES}+ independent sources, yellow = 1 source.</p>
<div class="grid">{''.join(cols)}</div>{truth_html}
<h2>Timeline ({len(findings)} findings)</h2>
<table><tr><td>Local</td><td>ID</td><td>Technique</td><td>Source</td><td>Item</td></tr>{rows}</table>
</body></html>"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(doc)


# ---------------------------------------------------------------- main
def main(argv=None):
    p = argparse.ArgumentParser(description="Autopsy tagged results -> MITRE ATT&CK evidence package")
    p.add_argument("findings", help="CSV exported from Autopsy tagged results")
    p.add_argument("--tags", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "tags.json"))
    p.add_argument("--out", default="results", help="output folder (default: results)")
    p.add_argument("--tz", default="America/New_York", help="case-local time zone (default America/New_York)")
    p.add_argument("--utc-offset", type=float, default=None, help="fixed offset instead of --tz, e.g. -4")
    p.add_argument("--truth", help="NIST answer-key CSV to score against")
    p.add_argument("--window", type=int, default=15, help="minutes allowed between finding and answer-key event")
    p.add_argument("--case", default="NIST CFReDS Data Leakage Case")
    a = p.parse_args(argv)

    local_tz, tz_label = get_local_tz(a.tz, a.utc_offset)
    lookup = load_tags(a.tags)
    findings, rejected, warnings = load_findings(a.findings, lookup, local_tz)
    tech_rows = score_techniques(findings, lookup)
    truth_result = score_against_truth(findings, a.truth, a.window, local_tz) if a.truth else None

    os.makedirs(a.out, exist_ok=True)
    out = lambda name: os.path.join(a.out, name)
    write_layer(out("navigator_layer.json"), tech_rows, a.case)
    write_csv(out("timeline.csv"),
              ["local_time", "utc_time", "attack_id", "technique", "tactic", "tag", "source",
               "data_source", "item", "comment", "outside_case_window", "input_line"],
              [[r["time_local"].strftime("%Y-%m-%d %H:%M:%S"), r["time_utc"].strftime("%Y-%m-%d %H:%M:%S"),
                r["id"], r["technique"], r["tactic"], r["tag"], r["source"], r["data_source"],
                r["item"], r["comment"], r["outside_window"], r["line"]]
               for r in sorted(findings, key=lambda x: x["time_utc"])])
    write_csv(out("evidence_report.csv"),
              ["attack_id", "technique", "tactic", "findings", "independent_sources", "status",
               "sources", "first_seen_local", "last_seen_local"],
              [[t["id"], t["technique"], t["tactic"], t["findings"], t["score"], t["status"],
                "; ".join(t["sources"]),
                t["first"].strftime("%Y-%m-%d %H:%M") if t["first"] else "",
                t["last"].strftime("%Y-%m-%d %H:%M") if t["last"] else ""] for t in tech_rows])
    write_csv(out("rejected_rows.csv"), ["input_line", "reason", "tag", "time", "source", "item"],
              [[r["line"], r["reason"], r["tag"], r["time_raw"], r["source"], r["item"]] for r in rejected])
    write_html(out("report.html"), a.case, tech_rows, findings, truth_result, tz_label)
    if truth_result:
        with open(out("truth_score.json"), "w", encoding="utf-8") as f:
            json.dump(truth_result, f, indent=2)

    # chain of custody: hash every input and output
    files = {"input": [a.findings, a.tags] + ([a.truth] if a.truth else []),
             "output": sorted(out(n) for n in os.listdir(a.out) if n != "run_manifest.json")}
    manifest = {"tool": f"leak2attack.py v{VERSION}", "run_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "timezone": tz_label,
                "sha256": {k: {os.path.basename(x): sha256_file(x) for x in v} for k, v in files.items()}}
    with open(out("run_manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    # console summary (what the camera sees during the demo)
    print(f"leak2attack v{VERSION} | {a.findings} | times in {tz_label}")
    print(f"  rows accepted : {len(findings)}")
    print(f"  rows rejected : {len(rejected)}  (see rejected_rows.csv)")
    for r in rejected:
        print(f"      line {r['line']}: {r['reason']}")
    for w in warnings:
        print(f"  [warn] {w}")
    print(f"\n  {'ATT&CK':10} {'TECHNIQUE':46} {'SRC':>3}  STATUS")
    for t in tech_rows:
        print(f"  {t['id']:10} {t['technique'][:46]:46} {t['score']:>3}  {t['status']}")
    passed = sum(t["status"] == "PASS" for t in tech_rows)
    found = sum(t["score"] > 0 for t in tech_rows)
    print(f"\n  corroborated: {passed}/{found} techniques found have {MIN_SOURCES}+ independent sources")
    if truth_result:
        tr = truth_result
        print(f"\n  vs NIST answer key (+/-{a.window} min): precision {tr['precision']:.2f} | "
              f"recall {tr['recall']:.2f} | F1 {tr['f1']:.2f}")
        print(f"  events found {tr['events_found']}/{tr['truth_events']} | "
              f"false positives {tr['false_positive_findings']} | missed {tr['false_negative_events']}")
        for m in tr["missed"]:
            print(f"      missed {m['event']} {m['time']} {m['id']}: {m['what']}")
        for x in tr["false_positives"]:
            print(f"      no key event near line {x['line']}: {x['time']} {x['id']} {x['item'][:60]}")
    print(f"\n  wrote: {', '.join(sorted(os.listdir(a.out)))} -> {a.out}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
