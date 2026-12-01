# Finding: <one sentence, specific, no adjectives>

| field | value |
| --- | --- |
| id | F<n> |
| severity | low / medium / high / critical |
| status | open / needs-repro / reported / fixed / closed-inconclusive |
| surface | component and how input arrives |
| device | `iPhone17,1`, iOS `18.7.2 (22H124)`, developer mode on/off, Lockdown Mode on/off |
| run directories | `runs/2026...-crash`, `runs/2026...-netcapture` |
| first seen | date |
| last verified | date + build |

## Summary

Two or three sentences: what the attacker controls, what the device does, what
changes as a result. No jargon the reader has to decode.

## Impact

One sentence naming the *boundary crossed*: "code execution inside the
WebContent process", "read access to another app's container", "TLS traffic
readable by the profile issuer". If no boundary is crossed, say so — an
availability bug is still a finding, just a cheap one.

## Affected versions

| build | result |
| --- | --- |
| 18.7.2 (22H124) | reproduces |
| 18.7.1 | reproduces |
| 26.0 beta 3 | not tested / fixed / still reproduces |

## Steps to reproduce

1. Build the harness app from `<commit / path>` and install it on the device.
2. Push `poc/minimised-<hash>.icc` to the app and call the parser entry point.
3. Observe the crash within `<N>` seconds.

Automation (preferred over prose):

```bash
ioslab crashes --analyze
python poc/run.py --input poc/minimised-<hash>.icc --runs 3
```

## Evidence

* `runs/.../crashes/*.ips` — faulting frame `ImageIO: ... + 0x1f4`
* `runs/.../analysis/crashes.json` — cluster with the same signature 3/3 runs
* `runs/.../logs/syslog.jsonl` — the `EXC_BAD_ACCESS` line and the guard line
* input hash and size: `sha256:…`, `312 bytes`

## What was ruled out

The part reviewers actually read:

* not a watchdog / memory-pressure kill (no `0x8badf00d`, no jetsam log);
* not an assertion in the harness app (faulting frame is system code);
* not a one-off (3/3 runs, same signature);
* not debugger-induced (reproduced with no debugger attached).

## Suggested fix

Only if you have one. "Validate the table length at parse time" beats "harden the
parser".

## Notes

Anything that would help whoever picks this up: related CVEs, why this code path
is unusual, which symbolication you could not resolve.

---

## Severity guide (this repo's convention, not Apple's)

| level | looks like |
| --- | --- |
| critical | memory corruption reachable without interaction, or a trust-store change with device-wide effect |
| high | controllable memory corruption behind one user action, or cross-boundary data access |
| medium | crash or info leak that needs local access, or a bypass of a documented restriction |
| low | defence-in-depth weakness, unexpected data in a backup, unnecessary entitlement |
| info | behaviour worth recording, no boundary crossed |

## Checklist before you send it anywhere

- [ ] reproduces on the latest public build, from a clean install of the harness
- [ ] minimal input included, with hash
- [ ] crash log included, unmodified
- [ ] impact states the boundary, not the technique
- [ ] no third-party data, no real credentials, no UDID in the shared copy
- [ ] `findings.json` in the run directory updated so `ioslab report` matches
