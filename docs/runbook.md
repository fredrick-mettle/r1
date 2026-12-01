# Runbook

Copy-paste recipes and the failures you will actually hit.

## One-time host setup

**macOS**

```bash
xcode-select --install                 # usbmuxd ships with the OS
python -m venv .venv && . .venv/bin/activate
pip install -e '.[device,dev]'
```

**Linux**

```bash
sudo apt install usbmuxd libimobiledevice-utils
sudo systemctl enable --now usbmuxd
python -m venv .venv && . .venv/bin/activate
pip install -e '.[device,dev]'
```

**On the device**

1. Settings → Privacy & Security → Developer Mode → on → restart → confirm.
2. Plug in, unlock, tap **Trust**, enter the passcode.
3. For iOS 17+ developer services, keep `sudo pymobiledevice3 remote tunneld`
   running in a second terminal. The tunnel is re-established on every reboot.

## Daily loop

```bash
ioslab doctor
ioslab logs --seconds 120 --grep 'EXC_|sandbox|amfi|keychain'
ioslab crashes --analyze
ioslab report
```

## Recipes

**Only Safari chatter, errors only**

```bash
ioslab logs --process Safari --grep 'Error|Fault|denied' --seconds 60
```

**Which process talked to which host**

```bash
ioslab netcapture --seconds 20
python - <<'EOF'
import json; d=json.load(open("runs/<run>/analysis/pcap.json"))
for h in d["hosts"][:20]: print(h["hosts"] if "hosts" in h else h["host"], h["processes"])
EOF
```

**A specific app's traffic only**

```bash
ioslab netcapture --process ExampleApp --seconds 30
```

**Crash triage over an existing sysdiagnose**

```bash
ioslab analyze /path/to/sysdiagnose/extracted   # picks up *.ips underneath
```

**Audit a profile someone sent you before installing it**

```bash
ioslab analyze profile.mobileconfig
openssl smime -verify -noverify -inform der -in profile.mobileconfig -out payload.plist  # if signed
ioslab analyze payload.plist 2>/dev/null || plutil -p payload.plist
```

**Encrypted backup, then audit it**

```bash
export IOSLAB_BACKUP_PASSWORD='…'      # never on the command line
ioslab backup
unset IOSLAB_BACKUP_PASSWORD
```

**Reproduce a capture later on another machine**

```bash
ioslab analyze runs/<run>/capture/capture.pcapng   # reads packets.jsonl next to it
```

## Failures and fixes

| symptom | cause | fix |
| --- | --- | --- |
| `usbmuxd not reachable` | daemon not running (Linux) | `sudo systemctl start usbmuxd`; check `ls -l /var/run/usbmuxd` |
| `device: none attached` | cable, trust, or locked | unlock, tap Trust; try another cable/port; `pymobiledevice3 usbmux list` |
| `not paired` / `PairingDialogResponsePending` | trust prompt never answered | unlock the phone and look at the screen; `pymobiledevice3 lockdown pair` |
| pairing lost after an iOS update | expected | re-pair; the host record is invalidated |
| `InvalidServiceError` / `Failed to start service` (iOS 17+) | tunneld not running | `sudo pymobiledevice3 remote tunneld`, retry with `--tunnel --udid …` |
| `netcapture` returns 0 packets | device idle, or no dev-mode services | generate traffic; the report says "0 packets" rather than failing silently |
| `syslog` capture is empty | filter too narrow, or relay needs unlock | drop `--process/--grep`, unlock the device |
| sysdiagnose times out | it takes minutes on device | raise `--timeout 1800`, keep the screen unlocked |
| backup fails with a password error | existing backup has another password | use the original password, or start a fresh runs dir |
| `no Manifest.db` after backup | interrupted transfer | check free space on both sides, retry |
| crash reports empty | none since last pull with `--erase` | iOS rotates them; pull before erasing |

## Hygiene for a test device

* Use a lab Apple ID, not your personal one, and turn off iCloud Photos/Backup
  for that account — otherwise "device traffic" includes your own sync.
* Airplane mode + Wi-Fi off is your baseline; turn one radio on at a time when
  capturing.
* Capture a 5-minute idle baseline after every iOS update; daemon noise changes.
* Keep `runs/` out of git; if you must share, share `report.md` and the specific
  artifact, after checking for names, phone numbers and file contents.
