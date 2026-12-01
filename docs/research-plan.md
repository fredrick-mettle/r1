# A staged research plan

Written for one person, one device they own, and limited evenings. Each stage
produces something you can look at; stop at any point and you still have a
useful record.

Set a lab journal: every command already writes into `runs/`, so the journal is
the sequence of run directories plus a line in `findings.json` per lead.

## Stage 0 — baseline before you touch anything

Goal: a description of "normal" so that later anomalies mean something.

```bash
ioslab doctor
ioslab inventory --reveal > /dev/null   # once, to record the UDID locally
ioslab profiles
ioslab backup                           # unencrypted baseline snapshot
ioslab logs --seconds 300
ioslab crashes --analyze
```

Write down: iOS build, hardware model, which profiles are installed, which
third-party apps are present, which daemons crash on an idle device. Note the
device's role — if it is your daily driver, get a second device for destructive
work.

Milestone: `ioslab report` produces a report you would be willing to show
someone else.

## Stage 1 — build the observation loop

Goal: you can capture a specific behaviour on demand, not just passively.

1. Start `sudo pymobiledevice3 remote tunneld` in its own terminal (needed for
   iOS 17+ developer services).
2. Practise narrowing: `ioslab logs --process Safari --grep 'WebKit' --seconds 30`.
3. Practise capture-and-attribute: open one app, `ioslab netcapture --seconds 15`,
   and confirm the flows carry that app's process name.
4. Confirm crash collection works by deliberately crashing one of your own apps
   in the debugger, then `ioslab crashes --analyze`.

Milestone: for any action, you can produce (log, packets, crash if relevant) and
say which process did it.

## Stage 2 — pick one surface and write down the hypothesis

Use `docs/attack-surface.md` §7. A good first hypothesis is narrow, falsifiable
and reachable:

* "An image with a corrupted ICC profile passed to ImageIO via my app produces a
  crash whose faulting frame is inside ImageIO, not in my app."
* "With Lockdown Mode on, my WKWebView build still reaches the JavaScript JIT
  for a trivial page."
* "A profile with a root CA makes Safari accept a certificate the device would
  otherwise reject."

Bad hypotheses: "find an iOS 0-day", "break the sandbox" — no observable, no
stopping condition.

## Stage 3 — generate inputs, not exploits

For a parser target:

```bash
# collect 200 seed images, then mutate offline (no device involved)
mkdir -p corpus raw && cp ~/Pictures/*.jpg corpus/
python tools/mutate.py corpus/ raw/ --count 5000     # your mutator; AFL-style bit flips
```

Then feed them through your own signed app (or Safari, for web content), and let
the crash reports triage. `ioslab crashes --analyze` scores and clusters; read
the top clusters first, and treat every "my app asserted" cluster as noise.

Rules that save weeks:

* keep the input that produced each crash — a crash without its input is a
  story, not a finding;
* minimise: shrink the input while the same signature still fires;
* one variable at a time: same build, same input class, same capture length;
* record the run directory name in your journal next to the input hash.

## Stage 4 — minimise and confirm

Success criteria are boring on purpose:

* the same faulting frame with the same exception type, three runs in a row;
* a minimal input under, say, a few hundred bytes;
* the crash is inside a system library (or crosses a boundary), not in your
  input validation;
* it reproduces on the *latest* release build, not only on a beta.

If the crash disappears when you re-run: it was probably memory pressure, a
watchdog, or a race. Record it as inconclusive and move on.

## Stage 5 — decide what it is

| what you have | what it is | next step |
| --- | --- | --- |
| crash in your own code, bad input handled poorly | your bug | fix it, note the pattern |
| crash in a system parser, no control of the fault address | availability/DoS | low value; report only if it is remotely reachable |
| crash in a system parser with attacker-influenced pointer/length | candidate memory-corruption bug | escalate: try to reach a controlled address, document precisely |
| same bug reachable without user interaction | high value | check Apple's category table before investing more |
| behaviour change that leaks data across a boundary | design/logic finding | document the boundary and the data |

Apple's categories (see `docs/attack-surface.md` §6) tell you what the ceiling
is. A WebContent crash is worth $10k; a WebContent escape is $300k; a kernel
reach is $1M. That difference is entirely about *how far past the first
boundary* you can demonstrate.

## Stage 6 — write it up, then decide about disclosure

Use `docs/finding-template.md`. Even if you never submit, the write-up is the
deliverable: it forces the reproducibility check.

Disclosure options, in order of preference:

1. **Apple Security Bounty** — report through `security.apple.com`, honour the
   embargo, keep the PoC private.
2. **Vendor-adjacent (a third-party app)** — their security contact, 90 days.
3. **Publish later** — after a fix or after the embargo, with the build numbers.

Never: sell it, demo it on someone else's device, or publish a working chain for
an unpatched build.

## Timeboxes that keep this sane

| stage | suggested budget | stop if |
| --- | --- | --- |
| 0–1 | one evening | doctor still fails (fix the host first) |
| 2 | one evening | you cannot state the hypothesis in two sentences |
| 3 | 2–3 evenings | no clusters above P3 after 5k inputs — the target is not paying |
| 4 | one evening per candidate | it does not reproduce in 3 runs |
| 5–6 | one evening | you cannot write the impact in one sentence |
