# Operation Data toolkit: tsk_collect.py + leak2attack.py

Two scripts, no Autopsy needed:

1. **tsk_collect.py** reads the NIST disk images with The Sleuth Kit (read-only) and writes a CSV of candidate findings, already tagged.
2. **leak2attack.py** maps the findings you keep to MITRE ATT&CK, checks each has 2+ independent sources, scores them against NIST's answer key, and writes the heatmap, timeline and report.

## Run it on your Mac (about 15 minutes, most of it fls reading the 5 GB PC image)

**One-time setup** in Terminal:
```
brew install sleuthkit
python3 -m pip install --user python-registry
```
If pip says "externally-managed-environment", add `--break-system-packages` to that line. python-registry is optional, but without it you lose the USB-device and network-share registry findings.

**1. Go to the folder and check the tools work**
```
cd ~/Downloads/leak2attack
python3 -m unittest test_leak2attack test_tsk_collect
```
Expect `OK`. The known-answer image tests show as "skipped" on a Mac unless you also `brew install mtools dosfstools libfaketime`. That's fine.

**2. Turn Wi-Fi off.** Your trust boundary says no network during analysis.

**3. Collect.** Swap in your real image paths. Drag a file into Terminal to paste its path.
```
python3 tsk_collect.py \
  --pc  "/path/to/cfreds_2015_data_leakage_pc.E01" \
  --usb "/path/to/rm#2.dd" \
  --cd  "/path/to/rm#3 image" \
  --authorized-usb "Authorized USB" \
  --out tsk_findings.csv
```
It prints the md5 of each image (compare with NIST), what it found, and writes `tsk_findings.csv` plus `tsk_findings_collect_log.txt` (every Sleuth Kit command it ran).

If the PC line says it can't read the image or file system, your Sleuth Kit build can't open .E01 files. Convert it once, then use the .raw file:
```
brew install libewf
ewfexport -t pc_raw -f raw "/path/to/pc.E01"
```

**4. Review.** Open `tsk_findings.csv` in Numbers or Excel. For each row ask "can I show this on camera?" Delete rows you can't defend, and change `auto` to `confirmed` on the rest. You can also add rows by hand for things the script can't find, like the deleted Outlook emails (tag `mail_delete`) or renamed files (`rename_masquerade`), as long as you put the artifact in the Artifact Type column. Save as CSV.

**5. Map and score.**
```
python3 leak2attack.py tsk_findings.csv --truth data/nist_ground_truth.csv --out results_real
open results_real/report.html
```
For the Navigator heatmap, turn Wi-Fi back on, go to mitre-attack.github.io/attack-navigator, then Open Existing Layer > Upload from local > `results_real/navigator_layer.json`.

**6. Fill the deck.** Paste the console output from steps 3 and 5 into the chat and the [__] placeholders on slides 4, 6 and 7 get filled in.

## What tsk_collect.py looks for

| Artifact (where on disk) | Tag | ATT&CK |
|---|---|---|
| Recent shortcut (.lnk) to a removable drive | removable_collect | T1025 |
| Recent shortcut (.lnk) to a network share; MountPoints2 and Network keys in NTUSER.DAT | share_collect | T1039 |
| USB devices in SYSTEM\...\USBSTOR not on `--authorized-usb` | usb_exfil | T1052.001 |
| Files on the USB image (deleted ones included) | usb_exfil | T1052.001 |
| Burn staging folder, files on the CD image, shortcuts to a CD drive | cd_exfil | T1052 |
| Google Drive sync folder and sync_log.log uploads | cloud_exfil | T1567.002 |
| New folders on a user's Desktop | staging | T1074.001 |
| File content doesn't match its extension (PK inside a .png) | ext_masquerade | T1036.008 |
| Prefetch for Eraser, CCleaner, SDelete; Recycle Bin $I records; deleted Desktop files; Drive DELETE lines | file_wipe | T1070.004 |

Not covered, so add these by hand if you find them: deleted Outlook email (`mail_delete`, T1070.008) and renamed files (`rename_masquerade`, T1036.005).

## Other files

| File | What it is |
|---|---|
| `tags.json` | 10 tags mapped to 10 ATT&CK techniques. Add a tag here, no code change |
| `test_leak2attack.py`, `test_tsk_collect.py` | 28 unit tests |
| `tests/build_test_images.py` | Builds two small known-answer disk images that copy the case, for testing tsk_collect.py |
| `data/nist_ground_truth.csv` | 17 events from NIST's answer key (leakage-answers.pdf, Section 3), mapped to ATT&CK by me. Times are suspect-PC local time (EDT) |
| `data/demo_replay_findings.csv` | **Replay data, not case findings.** Rebuilt from the answer key with planted mistakes, to show leak2attack's features |
| `data/adversarial_findings.csv` | 10 hostile rows: formula injection, look-alike tag, bad time, empty fields, 1970 timestomp |

Extra demo runs:
```
python3 leak2attack.py data/demo_replay_findings.csv --truth data/nist_ground_truth.csv --out results_demo
python3 leak2attack.py data/adversarial_findings.csv --out results_adversarial
```

## Outputs (in `--out`)

- `navigator_layer.json`: open at mitre-attack.github.io/attack-navigator (or a local copy) > Open Existing Layer > Upload. Score = independent sources. Yellow = 1, green = 2+
- `report.html`: same heatmap plus timeline and answer-key score. Opens offline in any browser
- `timeline.csv`, `evidence_report.csv`, `rejected_rows.csv`, `truth_score.json`
- `run_manifest.json`: SHA-256 of every input and output, for chain of custody

## How scoring works

- **Corroboration:** each technique's score is the number of *different* artifact types (set, so 5 Recycle Bin rows still count as 1). 2+ = PASS, 1 = FLAG, 0 = NOT FOUND.
- **Answer key:** a finding is a true positive if it has the same ATT&CK ID as an answer-key event and sits within ±15 minutes of it (`--window`). Precision = true-positive findings / all findings. Recall = answer-key events found / 17.

## Known limits

- tsk_collect.py rules can fire on innocent files (any new Desktop folder looks like staging). That's why step 4 exists.
- leak2attack only grades what you keep. A wrong tag on the right artifact still scores as a hit.
- Timestamps outside Mar 22 to 25 2015 get a warning but stay in, because a timestomped file is still evidence.
- Two artifacts from the same underlying event (an LNK file and its Jump List entry) count as two sources even though they are not truly independent.
- The ATT&CK mapping of the answer key is my judgment. CD-R burning has no sub-technique, so it maps to parent T1052.
