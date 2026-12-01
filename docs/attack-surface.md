# iOS attack surface, honestly mapped

This is the document to read before planning experiments. It separates what is
*reachable* on a modern iPhone from what only looks reachable in conference
talks, and it says which tool in this repo touches which surface.

Scope of the facts below: A12-class hardware and newer (iPhone XR/XS and later),
iOS 17 through iOS 26. Anything fast-moving (jailbreak availability, bounty
amounts) is dated and linked so you can check rather than trust.

---

## 1. "Bypass iPhone" is five different problems

People use one phrase for things that live on completely different layers. They
have very different difficulty and very different consequences.

| what you might mean | the actual barrier | publicly known state (Dec 2026) |
| --- | --- | --- |
| Get past the lock screen of a device you hold | Secure Enclave passcode throttling + SEP-wrapped keys | No public method on current iOS. Every credible "unlock service" is either an insider with the passcode or a scam. |
| Remove Activation Lock / iCloud lock | Apple's activation server + SEP | Only with the original owner's credentials. Server-side bypasses are fraud, not research. |
| Run unsigned code (jailbreak) | boot chain + AMFI + trust cache | Public jailbreaks stop around iOS 16.5.1 (kfd) for A12+. See §2 for bootrom-level work. |
| Escape an app sandbox / read another app's data | sandbox + entitlements + data protection | Requires a kernel or userspace bug per iOS version. This is what the bounty pays for. |
| Survive a targeted attack (spyware-style) | the whole chain plus persistence | Mercenary chains exist in the wild; none are public. |

Only the last three are legitimate research targets, and only when the device is
yours or you have written authorisation.

## 2. Boot chain: what is actually unpatchable

Apple's boot chain is SecureROM → iBoot → kernelcache (with kexts and the trust
cache) → userspace. Code signing is enforced at each hop, and the Secure Enclave
holds the keys. A *bootrom* bug beats all of it permanently, because SecureROM
is mask ROM.

| chips | devices | bootrom status |
| --- | --- | --- |
| A5–A11 | iPhone 4S … iPhone X, iPhone 8 | **checkm8** (2019). Permanent, works on every iOS version, needs USB + DFU. Basis of checkra1n/palera1n. |
| A12, A13 (+ S4/S5) | iPhone XR/XS/11 series, SE2, iPad 2018–2019, Watch S4/S5, HomePod mini | **usbliter8** (published 18 June 2026 by Paradigm Shift). EL1 code execution in SecureROM from a DWC2 USB DMA pointer underflow in DFU mode; needs physical access plus an RP2350 microcontroller, completes in under two seconds. Unpatchable in software. Reported as having no CVE or Apple advisory at publication. |
| A14 and later | iPhone 12 and newer | No public SecureROM exploit. Everything above the bootrom must be re-broken per iOS version. |

Sources: [usbliter8 write-up coverage](https://thehackernews.com/2026/06/unpatchable-usbliter8-exploit-breaks.html),
[technical summary](https://threat-intelligence.redeyesecurity.com/blog/usbliter8-apple-a12-a13-securerom-exploit-2026),
[community discussion](https://news.ycombinator.com/item?id=48585852).

Practical reading: if your test device is A12/A13, bootrom-level work is on the
table (it is a hardware lab project: DFU timing, a USB host you control, and
soldering). If it is A14 or newer, the bootrom is closed to you and the honest
targets are userspace: parsers, WebKit, radio daemons, configuration surfaces.

Note what a bootrom bug does *not* give you: the Secure Enclave still holds the
passcode and the class keys. `usbliter8` boots unsigned images and can demote
production mode; it does not decrypt a locked user's data.

## 3. What still enforces trust above the bootrom

| control | what it does | observable from userspace? |
| --- | --- | --- |
| AMFI + trust cache | only signed pages execute; trust cache whitelists | yes — log lines (`amfid`, `cs_invalid`, `taskgated`) |
| Code signing / provisioning | app validity, entitlements | yes — logs, `installd`/`amfid` behaviour, `inventory` entitlements |
| Sandbox (Seatbelt) | per-app file/network/mach access | yes — `deny(...)` lines in the log |
| Data protection classes | per-file keys tied to lock state | indirectly — what a backup contains at each class |
| TCC | privacy permissions per app | yes — `kTCCService*` log chatter |
| PAC / PPL | pointer integrity, page-table protection | as crash signatures (PAC failures look like `EXC_BAD_ACCESS` at odd addresses) |
| Lockdown Mode | disables JIT, message attachment classes, some APIs | yes — behaviour differences, log/`gestalt` change |
| SEP | key custody, passcode throttling | no direct interface; only effects |

## 4. Userspace surfaces, ranked by reachability

"Reachable from" is about the attacker's position, which is what decides
severity: a remote, no-interaction surface is worth 100× a local one.

| surface | inputs arrive via | reachable from | ioslab coverage | notes |
| --- | --- | --- | --- | --- |
| WebKit / JavaScriptCore | Safari, WKWebView, in-app browsers, Web Inspector | remote (a link) | `logs`, `crashes`, `netcapture` | JIT + GC make it the richest target; Lockdown Mode removes JIT |
| Media & document parsers (ImageIO, CoreGraphics, MediaToolbox, CoreText, libarchive) | photos, attachments, thumbnails, AirDrop, Quick Look | remote-ish (a message) | `crashes` (parser-image scoring), `logs` | crashes here are the classic memory-corruption signal |
| Networking daemons (mDNSResponder, configd, nehelper, CFNetwork) | Wi-Fi, cellular, local network | remote (same network) | `netcapture`, `logs` | plaintext DNS and mDNS are visible in captures |
| Radio stacks (Bluetooth, Wi-Fi, NFC, UWB, baseband) | proximity | remote, no interaction | none directly | needs radio hardware to fuzz; bounty pays $1M for AP-level results |
| Shortcuts / automation | user-installed shortcut, shared link | user interaction | `inventory` (app list), `logs` | under-researched; intents cross app boundaries |
| Configuration profiles / MDM | profile install, MDM push | user or org | `profiles`, `backup` | trust transfer: a root CA or proxy sees everything |
| Backup & restore path | USB/Wi-Fi to a computer, or a malicious backup | local (needs trust) | `backup` | `Manifest.db` parsing; restore accepts a lot of metadata |
| lockdownd / usbmux services | USB | local (needs unlock + trust) | `doctor`, all collection | dev services, AFC, pcapd, sysdiagnose live here |
| App layer (your own builds) | anything the app accepts | depends | `logs`, `crashes`, `netcapture` | the only place you get a debugger without a jailbreak |

## 5. What needs a jailbreak, and therefore is out of scope here

For A12+/iOS 17+ without a kernel bug you cannot:

* attach lldb to App Store apps, or use Frida on processes you did not build;
* load kexts, disable AMFI, or patch the trust cache;
* read another app's container, keychain items, or `Data/Library` files;
* run `dtrace`/`kdebug` traces, kernel KASAN, or zone debugging;
* intercept TLS of apps that pin certificates (no SSL kill switch).

Substitutes used in this repo: your own signed builds for instrumentation;
`sysdiagnose`, crash reports and `pcapd` for observation; `os_signpost` and
Instruments (DVT) for timing; Web Inspector for WebKit content; and the backup
path for a legitimate, documented view of what persists.

## 6. Where the money and the published work are

Apple's own category table (checked December 2026) — this is the authoritative
list, and it is not the $5M figure that circulates in blog posts:

| entry point | end point | max reward |
| --- | --- | --- |
| network attack, no user interaction | kernel | $2,000,000 |
| network attack, no user interaction | user space | $350,000 |
| network attack with interaction | kernel | $1,000,000 |
| wireless proximity (Apple radio) | application processor | $1,000,000 |
| browser attack | kernel / WebContent escape / WebContent exec | $1,000,000 / $300,000 / $10,000 |
| app sandbox escape | kernel / sensitive data | $500,000 / $100,000 |
| physical access to a locked device | sensitive user data | $500,000 |
| iCloud server-side | account data | $1,000,000 |

Source: [security.apple.com/bounty/categories](https://security.apple.com/bounty/categories/).
Bonuses apply for Lockdown Mode bypasses and beta-only findings.

Worth reading before you design an experiment:

* Apple Platform Security guide — the reference for what each control claims
* Google Project Zero's iOS series — the best public writing on parser and
  WebKit exploitation methodology
* the `checkm8` and `usbliter8` write-ups — what bootrom work actually costs
* `pymobiledevice3` documentation — the protocol layer this tool sits on
* Apple Security Bounty "examples" pages — what a qualifying report looks like

## 7. Choosing a target for a solo researcher

Ranked by (reachability × tooling available to you) ÷ (effort):

1. **A parser you can feed.** Build a small app that hands attacker-controlled
   bytes to ImageIO/CoreGraphics/CoreText, mutate inputs offline, and let crash
   reports do the triage. Everything is legal, nothing needs a jailbreak, and
   the bug class is the one that has produced most real iPhone 0-days.
2. **WebKit under Lockdown Mode.** The JIT is off, so the interesting question
   is which non-JIT paths still reach memory-unsafe code. Cheap to test, high
   value, and Apple pays a bonus.
3. **Configuration and MDM trust.** A profile is a legitimate, documented way to
   move trust onto a device. Auditing what a profile grants (`ioslab profiles`)
   and what it exposes downstream is real, reportable work.
4. **Backup and restore.** The `Manifest.db`/`Info.plist` surface is
   under-tested and locally reachable, and `ioslab backup` gives you the map.
5. **Radio.** Only with the hardware and the appetite for weeks of work; the
   reward is the highest and so is the barrier.
