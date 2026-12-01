# Methodology: how the numbers are made

Everything in `ioslab` that produces a score is a documented heuristic. None of
it is a severity rating, and none of it can tell you a bug is exploitable. The
scores exist for one purpose: ordering a reading queue when you have 300 crash
reports and one afternoon.

## Crash reports

`ioslab/analyze/crashlog.py` parses `.ips` (JSON header line + JSON body) and
legacy plist `.crash` files, then adds weights:

| condition | weight | why |
| --- | --- | --- |
| kernel panic (`bug_type` 210, `panicString`) | +5 | privileged, whole-device impact |
| exception is `EXC_BAD_ACCESS` / `EXC_BAD_INSTRUCTION` / `EXC_GUARD` / `EXC_CRASH` / `EXC_BREAKPOINT` | +3 | the process touched memory it does not own |
| `KERN_INVALID_ADDRESS` or `SIGSEGV` | +1 | same signal, different spelling across formats |
| `STACK_OVERFLOW` / guard page | +2 | attacker-influenced recursion |
| `0x8badf00d` / watchdog | +1 | hang, not memory safety, but often input-driven |
| a parser framework appears in the top six frames | +2 | the stack is somewhere attacker bytes get parsed |
| the top five frames are all system images | +2 | not a third-party app asserting on its own bug |
| top frame is an abort/assertion symbol (`__pthread_kill`, `abort`, `fatalError`, …) | −3 | deliberate abort; usually invalid input, not corruption |
| process is `SpringBoard`, `backboardd`, `launchd`, `watchdogd` | +1 | core daemon |

Clamped to 0–10: `P1 ≥ 7`, `P2 ≥ 5`, `P3 ≥ 3`, otherwise `P4`.

The parser-framework list (ImageIO, CoreGraphics, CoreText, MediaToolbox,
VideoToolbox, AudioToolbox, CoreMedia, AVFoundation, WebKit, JavaScriptCore,
libxml2, libarchive, SQLite, CFNetwork, Network, Security, CoreFoundation, …) is
the set of images where memory-unsafety is reachable with remote data. It is a
heuristic, not Apple's threat model.

"System" is decided from the image path: `/System/`, `/usr/lib/`,
`/usr/frameworks/` are system; `/private/var/containers/Bundle/Application/` is
third-party. When the path is missing, the image name is used, which is weaker —
reports with stripped `usedImages` will be mis-scored in the conservative
direction (treated as system).

Reports are clustered by `process:exception:image:symbol` of the faulting frame.
Three crashes with one signature is one lead; three crashes with three
signatures is usually noise.

## Syslog

The relay gives text lines; `parse_line` extracts timestamp, `process[pid]`,
`<Level>`, `[subsystem:category]` and the message, keeping the raw line always.
A line is "error-ish" if its level is `Error`/`Fault`/`Critical` or the message
contains error/failed/denied/invalid/panic/crash/abort/fault.

Ten patterns are counted (case-insensitive, matched against `process + message`):

| pattern | triage weight |
| --- | --- |
| memory fault / corruption | 6 |
| code signing / trust cache | 5 |
| sandbox denial | 4 |
| keychain / SEP / biometrics | 4 |
| TCC / privacy | 3 |
| jailbreak / instrumentation | 3 |
| entitlements | 3 |
| watchdog / hang | 2 |
| network policy | 2 |
| process launch | 1 |

…plus 1 if a pattern fires more than 1000 times in one capture.

Log text is not a verdict. A `deny(1) file-read-data` line is normal on any
device; the question is *which* process, *when*, and whether it repeats exactly
around an anomaly. Read the samples the tool keeps, not just the counts.

## Packet capture

`pcapd` gives per-packet pid/process metadata; `ioslab` writes a classic pcapng
with two link types (Ethernet and raw IP, since pcapd mixes them) plus
`packets.jsonl` for attribution. Decoding covers Ethernet (+VLAN), raw IP,
Linux SLL, IPv4/IPv6, TCP, UDP, plus DNS question names and TLS SNI.

Findings that get a weight:

| finding | weight |
| --- | --- |
| cleartext protocol flow (ftp/telnet/smtp/dns/http/pop3/imap/snmp/mqtt/sip) ≥ 512 bytes | 4 |
| ≥ 5 distinct DNS names visible in the clear | 2 |

Absence of cleartext means the capture was encrypted or empty, not that the
device is behaving. Attribution is per packet: if the process name is empty the
flow falls back to "unattributed", which is common for traffic from daemons
pcapd cannot name.

## Backups

`Manifest.db` (SQLite) is read read-only and immutable. For each row: domain,
path, `flags`, and whether a `file` blob is present. A row without a blob has no
content in the backup on this machine, so it is *listed* but not described as
exposed.

Sensitive-path list (`SENSITIVE` in `analyze/backup.py`) is heuristic by design:
messages, call history, contacts, calendar, reminders, notes, mail, Safari
history, keyboard cache, Wi-Fi networks, accounts, significant locations,
Health, photos, plus per-app domains. A missed path shows up as "not present";
that is a false negative you should notice, not a bug in iOS.

Weights: 5 for an encrypted backup's extractable sensitive item, 3 unencrypted,
+1 for Health, SMS/iMessage, or Safari history.

Two facts the report states explicitly:

* unencrypted backups omit Health and Keychain content by design;
* encrypted backups include them and are readable by anyone with the password —
  which is why `ioslab backup` only ever reads the password from an environment
  variable.

`flags` in `Manifest.db` changes meaning across iOS versions; `ioslab` reports
the raw values and their histogram rather than asserting a protection class it
cannot verify on your build.

## Configuration profiles

Each payload type maps to a fixed risk (`RISK_RULES` in `analyze/profile.py`):

| payload | severity | why it matters |
| --- | --- | --- |
| `com.apple.security.root` | critical | a root CA lets its holder impersonate any TLS site |
| `com.apple.mdm` | critical | remote configuration, install, query, wipe |
| `com.apple.security.pkcs12`, `…FDERecoveryKeyEscrow`, `…vpn.managed`, `com.apple.proxy.http.global` | high | key material, recovery key, or a path for all traffic |
| `com.apple.dnsSettings.managed`, `com.apple.wifi.managed`, `com.apple.Safari.proxy` | medium | resolution or Wi-Fi trust can be redirected |
| restrictions, web clips, Safari preferences | low/info | policy and cosmetic |

Profile severity drives triage weights 8/6/4/2/1.

## What the scores cannot do

* They do not survive contact with ground truth: an exploitable bug can score 2
  and a noisy crash loop can score 8. Read the reports.
* They are per-artifact, not comparable across artifact types. A "score 8" crash
  and a "score 8" profile are not the same kind of problem.
* Absence is not evidence: no sandbox denials in 60 seconds of log means your
  capture was short, not that the sandbox is idle.
* Symbolication is whatever the device gave you. Unsymbolicated frames reduce
  the parser and system-frame signals.

## Privacy of the artifacts themselves

* The UDID is stored as `dev-<sha256[:10]>` unless you pass `--reveal`.
* Reports quote log lines and file paths but not file contents.
* `runs/` is gitignored: a backup or a sysdiagnose contains personal data and
  does not belong in a repository.
