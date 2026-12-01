"""Command line entry point: ``ioslab``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__, collect, demo, env, report, ui
from .analyze import backup as backup_analysis
from .analyze import crashlog, detect, triage
from .analyze import pcap as pcap_analysis
from .analyze import profile as profile_analysis
from .analyze import syslog as syslog_analysis
from .artifacts import (
    Run,
    human_bytes,
    latest_run,
    list_runs,
    new_run,
    open_run,
    read_jsonl_file,
)
from .device import Device, DeviceError, DeviceUnavailable, backup_password

DEFAULT_RUNS_DIR = "runs"


# ----------------------------------------------------------------------
# parser
# ----------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ioslab",
        description=(
            "Observation-first iOS security research toolkit. Talks to a device you own, "
            "writes artifacts into a run directory, and analyses them offline."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "typical session:\n"
            "  ioslab doctor\n"
            "  ioslab inventory\n"
            "  ioslab logs --seconds 60\n"
            "  ioslab crashes --analyze\n"
            "  ioslab netcapture --seconds 20\n"
            "  ioslab report\n"
        ),
    )
    parser.add_argument("--version", action="version", version=f"ioslab {__version__}")
    parser.add_argument(
        "--runs-dir",
        default=DEFAULT_RUNS_DIR,
        help=f"where run directories are created (default: {DEFAULT_RUNS_DIR})",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def device_args(sub_parser: argparse.ArgumentParser) -> None:
        sub_parser.add_argument("--udid", help="target a specific device (default: first attached)")
        sub_parser.add_argument(
            "--tunnel",
            action="store_true",
            help="connect through the iOS 17+ developer tunnel (needs `pymobiledevice3 remote tunneld`)",
        )

    doctor = sub.add_parser("doctor", help="check host, usbmuxd, pairing, developer mode, tunnel")
    doctor.add_argument("--udid")
    doctor.set_defaults(func=cmd_doctor)

    inventory = sub.add_parser("inventory", help="device identity and installed apps")
    device_args(inventory)
    inventory.add_argument("--reveal", action="store_true", help="store the raw UDID (default: hashed)")
    inventory.set_defaults(func=cmd_inventory)

    logs = sub.add_parser("logs", help="capture the unified log for N seconds")
    device_args(logs)
    logs.add_argument("--seconds", type=float, default=30.0)
    logs.add_argument("--process", action="append", default=[], help="substring match, repeatable")
    logs.add_argument("--subsystem", action="append", default=[], help="substring match, repeatable")
    logs.add_argument("--grep", help="regex (or substring) filter on process/message")
    logs.add_argument("--max-lines", type=int, default=collect.MAX_SYSLOG_LINES)
    logs.set_defaults(func=cmd_logs)

    crashes = sub.add_parser("crashes", help="pull and score crash reports")
    device_args(crashes)
    crashes.add_argument("--erase", action="store_true", help="remove reports from the device after pulling")
    crashes.add_argument("--no-analyze", dest="analyze", action="store_false")
    crashes.set_defaults(func=cmd_crashes, analyze=True)

    diag = sub.add_parser("sysdiagnose", help="trigger a sysdiagnose and unpack it")
    device_args(diag)
    diag.add_argument("--timeout", type=float, default=900.0)
    diag.add_argument("--no-extract", dest="extract", action="store_false")
    diag.set_defaults(func=cmd_sysdiagnose, extract=True)

    net = sub.add_parser("netcapture", help="capture device traffic with pcapd")
    device_args(net)
    net.add_argument("--seconds", type=float, default=15.0)
    net.add_argument("--process", help="only packets from this process")
    net.add_argument("--max-packets", type=int, default=500_000)
    net.set_defaults(func=cmd_netcapture)

    backup_cmd = sub.add_parser("backup", help="make a local backup and audit what it contains")
    device_args(backup_cmd)
    backup_cmd.add_argument(
        "--password-env",
        default="IOSLAB_BACKUP_PASSWORD",
        help="environment variable holding the backup password (never pass it on the command line)",
    )
    backup_cmd.add_argument("--no-full", dest="full", action="store_false", help="incremental backup")
    backup_cmd.set_defaults(func=cmd_backup, full=True)

    profiles = sub.add_parser("profiles", help="list installed configuration profiles and MDM state")
    device_args(profiles)
    profiles.set_defaults(func=cmd_profiles)

    analyze = sub.add_parser("analyze", help="analyse an artifact offline (auto-detects type)")
    analyze.add_argument("path", help="crash log, syslog jsonl, pcap/pcapng, backup dir, .mobileconfig")
    analyze.add_argument("--json", action="store_true", help="print the raw analysis JSON")
    analyze.add_argument("--save", metavar="RUN", help="write the analysis into this run directory")
    analyze.set_defaults(func=cmd_analyze)

    report_cmd = sub.add_parser("report", help="render a run directory to markdown")
    report_cmd.add_argument("--run", help="run directory (default: newest under --runs-dir)")
    report_cmd.add_argument("--out", help="output markdown path")
    report_cmd.add_argument("--title")
    report_cmd.add_argument("--print", dest="to_stdout", action="store_true")
    report_cmd.set_defaults(func=cmd_report)

    demo_cmd = sub.add_parser("demo", help="build a synthetic run (no device needed) to see the whole pipeline")
    demo_cmd.set_defaults(func=cmd_demo)

    runs = sub.add_parser("runs", help="list run directories")
    runs.set_defaults(func=cmd_runs)

    findings = sub.add_parser("findings", help="show or seed the findings file for a run")
    findings.add_argument("--run", help="run directory (default: newest)")
    findings.add_argument("--init", action="store_true", help="write a template findings.json")
    findings.set_defaults(func=cmd_findings)

    return parser


# ----------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------
def _connect(args: argparse.Namespace) -> Device:
    return Device.connect(getattr(args, "udid", None), tunnel=getattr(args, "tunnel", False))


def _start(args: argparse.Namespace, label: str) -> Run:
    return new_run(Path(args.runs_dir), label)


def _resolve_run(args: argparse.Namespace) -> Run:
    if getattr(args, "run", None):
        return open_run(Path(args.run))
    run = latest_run(Path(args.runs_dir))
    if run is None:
        raise SystemExit(f"no runs under {args.runs_dir}; collect something first")
    return run


def _print_json(payload: Any) -> None:
    print(json.dumps(payload, indent=2, default=str))


def _save_analysis(run: Run, name: str, payload: Any) -> None:
    relpath = f"analysis/{name}.json"
    run.write_json(relpath, payload)
    run.record("analysis", relpath, analysis=name)


# ----------------------------------------------------------------------
# commands
# ----------------------------------------------------------------------
def cmd_doctor(args: argparse.Namespace) -> int:
    checks = env.doctor(getattr(args, "udid", None), runs_dir=Path(args.runs_dir))
    print(env.render(checks))
    return env.exit_code(checks)


def cmd_inventory(args: argparse.Namespace) -> int:
    with _connect(args) as device:
        run = _start(args, f"inventory-{device.info.product_type or 'device'}")
        payload = collect.inventory(device, run, reveal=args.reveal)
    apps = payload["apps"]
    third_party = [app for app in apps if app["type"] not in {"System", "System (Hidden)"}]
    print(f"device   {payload['device'].get('product_type')} iOS {payload['device'].get('ios_version')}")
    print(f"tag      {payload['device'].get('device_tag')}")
    print(f"apps     {len(apps)} total, {len(third_party)} third-party")
    print(f"run      {run.root}")
    if third_party:
        rows = [(app["bundle_id"], app["version"], app["type"]) for app in third_party[:20]]
        print()
        print(ui.table(["bundle id", "version", "type"], rows))
    return 0


def cmd_logs(args: argparse.Namespace) -> int:
    with _connect(args) as device:
        run = _start(args, "logs")
        result = collect.capture_logs(
            device,
            run,
            seconds=args.seconds,
            processes=args.process,
            subsystems=args.subsystem,
            grep=args.grep,
            max_lines=args.max_lines,
        )
    payload = syslog_analysis.analyze(read_jsonl_file(run.root / "logs/syslog.jsonl"))
    _save_analysis(run, "syslog", payload)

    print(f"captured {result['lines']} lines in {args.seconds:g}s -> {run.root}")
    if not payload["lines"]:
        print("nothing matched the filters")
        return 0
    print()
    rows = [(row["process"], row["count"], row["errors"]) for row in payload["by_process"][:12]]
    print(ui.table(["process", "lines", "error-ish"], rows))
    if payload["keyword_hits"]:
        print("\nsecurity-relevant patterns:")
        hits = [
            (hit["name"], hit["count"], ", ".join(f"{n}({c})" for n, c in hit["top_processes"][:3]))
            for hit in payload["keyword_hits"][:12]
        ]
        print(ui.table(["pattern", "matches", "top processes"], hits))
    return 0


def cmd_crashes(args: argparse.Namespace) -> int:
    with _connect(args) as device:
        run = _start(args, "crashes")
        files = collect.pull_crashes(device, run, erase=args.erase)
    print(f"pulled {len(files)} crash reports -> {run.root}")
    if not args.analyze or not files:
        return 0

    payload = crashlog.analyze_paths(files)
    _save_analysis(run, "crashes", payload)
    summary = payload["summary"]
    print(
        f"parsed {summary['reports']} reports, {summary['clusters']} signatures, "
        f"{summary['p1']} P1 / {summary['p2']} P2"
    )
    if payload["clusters"]:
        print()
        rows = [
            (
                cluster["priority"],
                cluster["score"],
                cluster["count"],
                cluster["process"],
                cluster["top_frame"][:70],
            )
            for cluster in payload["clusters"][:15]
        ]
        print(ui.table(["pri", "score", "n", "process", "top frame"], rows))
    if payload["errors"]:
        print(f"\n{len(payload['errors'])} files could not be parsed (see analysis/crashes.json)")
    return 0


def cmd_sysdiagnose(args: argparse.Namespace) -> int:
    with _connect(args) as device:
        run = _start(args, "sysdiagnose")
        print("collecting sysdiagnose on device (this can take several minutes)...")
        summary = collect.make_sysdiagnose(device, run, timeout=args.timeout, extract=args.extract)
    print(f"archive  {summary['archive']} ({human_bytes(summary.get('bytes'))})")
    if "files" in summary:
        print(f"unpacked {summary['files']} files, {summary.get('crashes', 0)} crash/panic reports")
    if summary.get("extract_error"):
        print(f"extract failed: {summary['extract_error']}")
    return 0


def cmd_netcapture(args: argparse.Namespace) -> int:
    with _connect(args) as device:
        run = _start(args, "netcapture")
        result = collect.capture_packets(
            device,
            run,
            seconds=args.seconds,
            process=args.process,
            max_packets=args.max_packets,
        )
    print(f"captured {result['packets']} packets ({human_bytes(result['bytes'])}) -> {run.root}")

    attribution = list(read_jsonl_file(run.root / "capture/packets.jsonl"))
    payload = pcap_analysis.analyze(run.root / "capture/capture.pcapng", attribution=attribution)
    _save_analysis(run, "pcap", payload)

    if payload["hosts"]:
        print()
        rows = [
            (
                entry["host"],
                ", ".join((entry["sni"] or entry["dns"] or [])[:2]) or "-",
                entry["packets"],
                human_bytes(entry["bytes"]),
                ", ".join(entry["processes"][:2]) or "-",
            )
            for entry in payload["hosts"][:15]
        ]
        print(ui.table(["host", "name", "pkts", "bytes", "process"], rows))
    if payload["cleartext"]:
        print("\ncleartext traffic:")
        rows = [
            (entry["protocol"], entry["dst"], entry["port"], human_bytes(entry["bytes"]))
            for entry in payload["cleartext"][:10]
        ]
        print(ui.table(["proto", "dst", "port", "bytes"], rows))
    return 0


def cmd_backup(args: argparse.Namespace) -> int:
    password = backup_password(args.password_env)
    if password and len(password) < 8:
        print("warning: backup password is shorter than 8 characters", file=sys.stderr)
    with _connect(args) as device:
        run = _start(args, "backup")
        result = collect.make_backup(device, run, password=password, full=args.full)
    print(f"backup  {collect.describe_backup(result)}")

    payload = backup_analysis.audit(Path(result["path"]))
    _save_analysis(run, "backup", payload)
    print(
        f"entries {payload['files']} in {payload['domains']} domains, "
        f"{payload['extractable']} with content, "
        f"{'encrypted' if payload['encrypted'] else 'unencrypted'}"
    )
    if payload["sensitive"]:
        print()
        rows = [(hit["label"], hit["files"], hit["extractable"], hit["why"]) for hit in payload["sensitive"][:15]]
        print(ui.table(["sensitive item", "entries", "content", "why"], rows))
    for note in payload["notes"]:
        print(f"note    {note}")
    return 0


def cmd_profiles(args: argparse.Namespace) -> int:
    with _connect(args) as device:
        run = _start(args, "profiles")
        payload = collect.list_profiles(device, run)
    audited = profile_analysis.audit_installed(payload)
    _save_analysis(run, "profiles", audited)
    print(f"{audited['count']} profiles, worst severity: {audited['severity']}")
    if audited["profiles"]:
        rows = [
            (
                row["severity"],
                row["name"] or row["identifier"],
                row["organization"],
                ", ".join(row["types"])[:60],
            )
            for row in audited["profiles"]
        ]
        print(ui.table(["severity", "profile", "organisation", "payloads"], rows))
    if not audited["count"]:
        print("no configuration profiles installed")
    return 0


def cmd_analyze(args: argparse.Namespace) -> int:
    path = Path(args.path).expanduser()
    if not path.exists():
        print(f"no such file: {path}", file=sys.stderr)
        return 2
    kind = detect(path)
    payload: Any
    printer = _print_json if args.json else _summary_printer(kind)

    if kind == "crash":
        files = sorted(path.rglob("*.ips")) + sorted(path.rglob("*.crash")) if path.is_dir() else [path]
        payload = crashlog.analyze_paths(files)
    elif kind == "syslog":
        payload = syslog_analysis.analyze(read_jsonl_file(path))
    elif kind == "pcap":
        attribution = []
        sidecar = path.with_name("packets.jsonl")
        if sidecar.exists():
            attribution = list(read_jsonl_file(sidecar))
        payload = pcap_analysis.analyze(path, attribution=attribution)
    elif kind == "backup":
        payload = backup_analysis.audit(path)
    elif kind == "profile":
        try:
            payload = profile_analysis.audit(profile_analysis.load(path), name=path.name)
        except profile_analysis.ProfileError as exc:
            print(str(exc), file=sys.stderr)
            return 2
    else:
        print(
            f"cannot tell what {path.name} is; pass a crash log, jsonl, pcap, backup dir or profile",
            file=sys.stderr,
        )
        return 2

    printer(payload)
    if args.save:
        run = open_run(Path(args.save))
        _save_analysis(run, kind if kind != "crash" else "crashes", payload)
        print(f"\nsaved to {run.root}/analysis/", file=sys.stderr)
    return 0


def _summary_printer(kind: str):
    def crash(payload: dict) -> None:
        summary = payload["summary"]
        print(
            f"{summary['reports']} reports, {summary['clusters']} signatures, {summary['p1']} P1 / {summary['p2']} P2"
        )
        rows = [
            (c["priority"], c["score"], c["count"], c["process"], c["top_frame"][:60]) for c in payload["clusters"][:20]
        ]
        print(ui.table(["pri", "score", "n", "process", "top frame"], rows))

    def logs(payload: dict) -> None:
        print(f"{payload['lines']} lines, {payload['errors']} error-ish")
        rows = [(h["name"], h["count"]) for h in payload["keyword_hits"][:15]]
        if rows:
            print(ui.table(["pattern", "matches"], rows))

    def network(payload: dict) -> None:
        print(
            f"{payload['packets']} packets, {human_bytes(payload['bytes'])}, "
            f"{payload['undecoded']} undecoded, {len(payload['tls_names'])} TLS names"
        )
        rows = [
            (h["host"], ", ".join((h["sni"] or h["dns"] or [])[:2]) or "-", h["packets"], human_bytes(h["bytes"]))
            for h in payload["hosts"][:20]
        ]
        print(ui.table(["host", "name", "pkts", "bytes"], rows))
        if payload["cleartext"]:
            print("\ncleartext:")
            print(
                ui.table(
                    ["proto", "dst", "port", "bytes"],
                    [(c["protocol"], c["dst"], c["port"], human_bytes(c["bytes"])) for c in payload["cleartext"][:10]],
                )
            )

    def backup(payload: dict) -> None:
        device = payload.get("device", {})
        print(
            f"{device.get('product_type')} iOS {device.get('ios_version')} - "
            f"{'encrypted' if payload['encrypted'] else 'unencrypted'}, {payload['files']} entries, "
            f"{payload['extractable']} with content"
        )
        rows = [(h["label"], h["files"], h["extractable"]) for h in payload["sensitive"][:20]]
        if rows:
            print(ui.table(["sensitive item", "entries", "content"], rows))
        for note in payload["notes"]:
            print(f"note: {note}")

    def profile(payload: dict) -> None:
        print(f"{payload.get('display_name') or payload.get('identifier')} - severity {payload['severity']}")
        rows = [(p["severity"], p["type"], p["label"]) for p in payload["payloads"]]
        if rows:
            print(ui.table(["severity", "payload type", "label"], rows))
        for line in payload["summary"]:
            print(f"- {line}")

    return {
        "crash": crash,
        "syslog": logs,
        "pcap": network,
        "backup": backup,
        "profile": profile,
    }.get(kind, _print_json)


def cmd_report(args: argparse.Namespace) -> int:
    run = _resolve_run(args)
    target = Path(args.out) if args.out else run.root / "report.md"
    report.write(run, target, title=args.title)
    if args.to_stdout:
        print(target.read_text(encoding="utf-8"))
    else:
        candidates = triage.build(run)
        print(f"report  {target}")
        print(f"triage  {len(candidates)} candidates")
        for candidate in candidates[:8]:
            print(f"  {candidate['priority']}  {candidate['score']:>2}  {candidate['title']}")
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    run = demo.build_demo_run(Path(args.runs_dir))
    candidates = triage.build(run)
    print(f"demo run  {run.root}")
    print(f"report    {run.root / 'report.md'}")
    print(f"triage    {len(candidates)} candidates")
    for candidate in candidates[:8]:
        print(f"  {candidate['priority']}  {candidate['score']:>2}  {candidate['title']}")
    return 0


def cmd_runs(args: argparse.Namespace) -> int:
    runs = list_runs(Path(args.runs_dir))
    if not runs:
        print(f"no runs under {args.runs_dir}")
        return 0
    rows = []
    for run in runs[-20:]:
        manifest = run.manifest()
        device = manifest.get("device", {})
        rows.append(
            (
                run.root.name,
                device.get("product_type", "-"),
                f"iOS {device.get('ios_version', '-')}",
                len(manifest.get("artifacts", [])),
            )
        )
    print(ui.table(["run", "device", "ios", "artifacts"], rows))
    return 0


FINDING_TEMPLATE = [
    {
        "id": "F1",
        "title": "short, specific title",
        "severity": "low|medium|high|critical",
        "status": "open",
        "surface": "which component / attack surface",
        "summary": "what happens, in two sentences",
        "impact": "what an attacker gains",
        "repro": "numbered steps, exact build and device",
        "evidence": ["badge crash log", "pcap", "log lines"],
        "next": "the next experiment",
    }
]


def cmd_findings(args: argparse.Namespace) -> int:
    run = _resolve_run(args)
    if args.init:
        target = run.root / "findings.json"
        if target.exists():
            print(f"{target} already exists")
            return 1
        run.write_json("findings.json", FINDING_TEMPLATE)
        print(f"wrote {target}")
        return 0
    findings = run.read_json("findings.json") or []
    if not findings:
        print(f"no findings recorded in {run.root} (use --init to start one)")
        return 0
    rows = [
        (item.get("id", ""), item.get("severity", ""), item.get("status", ""), item.get("title", ""))
        for item in findings
    ]
    print(ui.table(["id", "severity", "status", "title"], rows))
    return 0


# ----------------------------------------------------------------------
# main
# ----------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except DeviceUnavailable as exc:
        print(f"device unavailable: {exc}", file=sys.stderr)
        return 2
    except DeviceError as exc:
        print(f"device error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130
    except (backup_analysis.BackupError, profile_analysis.ProfileError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
