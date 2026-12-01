# ioslab

An observation-first iOS security research toolkit for **hardware you own**.

It connects to a physical iPhone/iPad over USB, records what the device is
willing to tell you (unified log, crash reports, sysdiagnose, packet captures,
backups, configuration profiles), stores each session as a self-describing run
directory, and analyses those artifacts offline — crash-log triage, security
relevant log patterns, per-process network flows, backup exposure, profile and
MDM risk.

It is deliberately *not* an exploit framework. On A12 and newer hardware running
iOS 17+ there is no public bootrom-level jailbreak, so the interesting work is
measurement: knowing exactly what a hostile input did to your own device, and
being able to reproduce it. See [`docs/attack-surface.md`](docs/attack-surface.md)
for the honest map of what is and is not reachable.

---

## Install

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e '.[device,dev]'     # 'device' pulls in pymobiledevice3
```

Host requirements for the device commands:

| platform | needs |
| --- | --- |
| macOS | `usbmuxd` ships with the OS; Xcode for `xcrun devicectl`-based extras |
| Linux | `usbmuxd` (`sudo apt install usbmuxd libimobiledevice-utils`), `sudo systemctl enable --now usbmuxd` |
| both | on the device: **unlock**, **Trust This Computer**, and (iOS 16+) **Settings → Privacy & Security → Developer Mode** |
| iOS 17+ dev services | a second terminal running `sudo pymobiledevice3 remote tunneld` |

## 60 seconds, no phone

```bash
ioslab demo                 # builds runs/<timestamp>-demo with synthetic artifacts
$EDITOR runs/*-demo/report.md
```

The demo exercises the real analysers on synthetic-but-wire-correct data
(Ethernet/IP/TCP/UDP frames, DNS and TLS ClientHellos, `.ips` crash reports, a
`Manifest.db` backup, a `.mobileconfig` profile). Nothing is mocked out except
the device.

## With a device

```bash
ioslab doctor                     # host, usbmuxd, pairing, developer mode, tunnel
ioslab inventory                  # identity + installed apps (UDID hashed)
ioslab profiles                   # installed profiles / MDM enrolment, risk-ranked
ioslab logs --seconds 60          # unified log -> analysis
ioslab crashes --analyze          # pull crash reports, score and cluster them
ioslab netcapture --seconds 20    # pcapd capture + per-process flow attribution
IOSLAB_BACKUP_PASSWORD=... ioslab backup   # local backup + exposure audit
ioslab report                     # markdown report for the newest run
```

Every command creates `runs/<UTC timestamp>-<label>/` containing the raw
artifact, an `analysis/*.json` view, and a `run.json` manifest. `ioslab report`
renders any run directory — on any machine, with no device attached.

## Commands

| command | what it captures | analysis |
| --- | --- | --- |
| `doctor` | host/tool/pairing state | pass/fail with next steps |
| `inventory` | device identity, all installed apps | third-party app table, entitlement keys |
| `logs` | unified log relay (filtered) | per-process counts, error rate, 10 security patterns |
| `crashes` | `/var/mobile/Library/Logs/CrashReporter` | parsed `.ips`/`.crash`, scored, clustered by signature |
| `sysdiagnose` | on-device sysdiagnose tarball | unpacked, crash/panic count |
| `netcapture` | pcapd traffic + pid attribution | flows, hosts, TLS SNI, DNS names, cleartext protocols |
| `backup` | local iTunes-style backup | domain map, sensitive-artifact exposure, keychain presence |
| `profiles` | `com.apple.MCInstall` profile list | payload risk (root CA, MDM, proxy, DNS, VPN) |
| `analyze` | offline: any artifact | auto-detects type and prints the same analysis |
| `report` | a run directory | markdown report + ranked triage queue |
| `findings` | `findings.json` in a run | list/seed structured findings |
| `demo` | synthetic run | end-to-end pipeline without hardware |

## What this is not

* No lock-screen, passcode, Activation Lock or iCloud-lock bypass. Not supported,
  not implemented, not planned. Those techniques hurt people who have lost a
  phone; if you need device recovery, use Apple's account recovery.
* No jailbreak, kernel exploit, code-signing bypass, or injection into apps you
  do not build. Without a kernel bug on A12+/iOS 17+, none of that is possible
  anyway — see the attack-surface doc.
* No spyware-adjacent capability: no persistence, no covert collection, nothing
  that runs on a device you are not holding while it collects.

## Research workflow and docs

* [`docs/scope-and-ethics.md`](docs/scope-and-ethics.md) — authorisation, data handling, disclosure
* [`docs/attack-surface.md`](docs/attack-surface.md) — what is reachable on modern hardware, and with what
* [`docs/research-plan.md`](docs/research-plan.md) — a staged plan from baseline to a written finding
* [`docs/methodology.md`](docs/methodology.md) — exactly how the scores and patterns are computed
* [`docs/runbook.md`](docs/runbook.md) — copy-paste recipes and the usual failures
* [`docs/finding-template.md`](docs/finding-template.md) — report skeleton that survives triage

## Layout

```
ioslab/
  device.py      pymobiledevice3 wrapper (one private event loop per connection)
  collect.py     collection drivers
  analyze/       crashlog, syslog, pcap, backup, profile, triage  (stdlib only)
  report.py      markdown renderer
  demo.py        synthetic artifacts + demo run
  cli.py         argparse front end
tests/           pytest, all offline
```

## Development

```bash
make test      # pytest
make lint      # ruff check + format --check
make demo      # synthetic run
```

Artifacts under `runs/` are gitignored on purpose: backups and logs contain
personal data. Keep them out of commits and keep the report, not the dump.
