# Scope, authorisation, and data handling

## The line this project holds

Allowed:

* your own hardware, including a device you bricked yourself;
* hardware you have written, specific permission to test (a client engagement, a
  lab, a university course);
* your own apps, with your own signing identity, on your own device;
* public, documented interfaces — the ones Apple ships for developers.

Not allowed, and not implemented here:

* passcode, Activation Lock, or iCloud-lock bypass on a device you do not own;
* anything that requires someone else's phone to be in the room (a "found"
  device, a borrowed device, a partner's device without consent);
* spyware-style persistence or covert collection;
* selling, brokering, or demonstrating a working chain against an unpatched
  build;
* using the tool to read another person's data from a backup they gave you for a
  different reason.

The practical test: **who is holding the device, and whose data is it?** If the
answer to either is "someone who has not agreed to this", stop.

## Why the code refuses certain things by construction

* `ioslab backup` reads the password only from an environment variable, so it
  does not end up in shell history or a process listing.
* `ioslab` never writes to the device's user data: no `--erase` unless you ask,
  no profile installation, no app installation, no keychain extraction.
* the UDID is hashed in reports; `--reveal` is opt-in and per run.
* `runs/` is gitignored because backups, logs and `sysdiagnose` contain personal
  data.

## Authorised testing checklist

- [ ] I own the device, or I have written permission naming the device and dates.
- [ ] The device has been wiped or is a dedicated lab device; no third-party data.
- [ ] A lab Apple ID is signed in, not a personal one.
- [ ] I know how to restore it (DFU + IPSW) before I start.
- [ ] I have told whoever shares my network that I am capturing traffic.
- [ ] I know the disclosure route: Apple Security Bounty, or the vendor's contact.

## Data handling

| artifact | contains | keep | destroy |
| --- | --- | --- | --- |
| `inventory/` | app list, device identity | while the project runs | when done |
| `logs/` | process names, file paths, sometimes device names | while the project runs | when done |
| `crashes/` | memory addresses, paths | with the finding | when the finding closes |
| `capture/` | destinations, SNI, DNS names, cleartext payloads | minimal window | after analysis |
| `backup/` | **real personal data** | only until the audit is written | immediately after |
| `sysdiagnose/` | the most personal artifact of all | only what you extract | immediately after |
| `report.md`, `findings.json` | what you chose to include | with the finding | — |

Rule of thumb: keep the *report*, not the *dump*. If a report needs a log line,
quote the line, not the file.

## Disclosure

1. Report privately, through the vendor's security channel.
2. Respect the embargo; do not publish, demo, or hint at the mechanism.
3. Give a reproducible PoC with the minimum needed to demonstrate the boundary.
4. After a fix (or after the agreed window), publish with the fixed build number
   so the write-up is useful rather than dangerous.

If you are unsure whether something is in scope, the answer is usually to ask
the vendor's security team before you invest more evenings in it.
