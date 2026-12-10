"""Command-line entry point and dispatcher. Modules register their subcommands here as they are built."""
from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .config import ConfigError, Settings, load_settings
from .corelib import load_core
from .database.db import ShadowTermDB
from .logging_setup import setup_logging
from .modules.darkwatch import DarkWatchManager
from .modules.forensics import (
    ForensicsManager,
    format_case_detail,
    format_cases_list,
    format_hash_output,
)
from .modules.logwatch import (
    LogWatchManager,
    format_log_entries_table,
    format_source_status_report,
)
from .modules.netwatch import NetWatchMonitor, format_netwatch_detail_report
from .modules.syswatch import SysWatchMonitor, format_detail_report
from .modules.threatwatch import (
    ThreatWatchManager,
    format_sync_results,
    format_threat_items_table,
)

log = logging.getLogger("shadowterm.cli")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shadowterm",
        description="Terminal-based Linux monitoring and threat-intelligence workstation.",
    )
    parser.add_argument("-v", "--version", action="version", version=f"shadowterm {__version__}")
    parser.add_argument("--config", metavar="FILE", help="path to a settings.toml file")

    sub = parser.add_subparsers(dest="command", metavar="<command>")
    sub.add_parser("info", help="show version, config source, log file and C core status")

    syswatch_parser = sub.add_parser("syswatch", help="display Linux system summary")
    syswatch_parser.add_argument(
        "--top",
        type=int,
        default=8,
        metavar="N",
        help="number of top processes to display (default: 8)",
    )

    netwatch_parser = sub.add_parser("netwatch", help="display network interface summary")
    netwatch_parser.add_argument(
        "--iface",
        metavar="IFACE",
        default=None,
        help="specific authorised network interface to inspect",
    )

    tw_parser = sub.add_parser("threatwatch", help="public cyber-threat intelligence feeds")
    tw_sub = tw_parser.add_subparsers(dest="tw_action", metavar="<action>")
    tw_list = tw_sub.add_parser("list", help="list cached threat intelligence items")
    tw_list.add_argument("--limit", type=int, default=25, help="max rows to display")
    tw_list.add_argument(
        "--severity",
        default=None,
        help="filter by severity (CRITICAL/HIGH/MEDIUM/INFO)",
    )
    tw_sub.add_parser("sync", help="fetch latest public ThreatWatch feeds over HTTPS")
    tw_search = tw_sub.add_parser("search", help="search cached ThreatWatch records")
    tw_search.add_argument("query", help="keyword or CVE ID to match")
    tw_search.add_argument("--limit", type=int, default=25, help="max rows to display")

    dw_parser = sub.add_parser("darkwatch", help="published dark-web & ransomware research")
    dw_sub = dw_parser.add_subparsers(dest="dw_action", metavar="<action>")
    dw_list = dw_sub.add_parser("list", help="list cached DarkWatch research items")
    dw_list.add_argument("--limit", type=int, default=25, help="max rows to display")
    dw_list.add_argument("--severity", default=None, help="filter by severity")
    dw_sub.add_parser("sync", help="fetch latest published DarkWatch research over HTTPS")
    dw_search = dw_sub.add_parser("search", help="search cached DarkWatch records")
    dw_search.add_argument("query", help="keyword or actor name to match")
    dw_search.add_argument("--limit", type=int, default=25, help="max rows to display")
    dw_import = dw_sub.add_parser("import", help="import local JSON/RSS research snapshot offline")
    dw_import.add_argument("file", help="path to local JSON or RSS file")

    forensics_parser = sub.add_parser(
        "forensics", help="file integrity hashing and local case management"
    )
    forensics_sub = forensics_parser.add_subparsers(
        dest="forensics_action", metavar="<action>"
    )

    hash_parser = forensics_sub.add_parser("hash", help="compute SHA-256 hash of a file")
    hash_parser.add_argument("target", help="path to target file")
    hash_parser.add_argument(
        "--case",
        metavar="NAME",
        default=None,
        help="record evidence under case NAME (auto-creates case if missing)",
    )
    hash_parser.add_argument(
        "--notes",
        default="",
        help="provenance or acquisition notes for the evidence record",
    )

    case_parser = forensics_sub.add_parser("case", help="manage local forensic case records")
    case_sub = case_parser.add_subparsers(dest="case_action", metavar="<case-action>")
    case_sub.add_parser("list", help="list all local forensic cases")

    case_create = case_sub.add_parser("create", help="create a new forensic case")
    case_create.add_argument("name", help="unique case name")
    case_create.add_argument("--notes", default="", help="initial case notes")

    case_show = case_sub.add_parser("show", help="show case metadata and registered evidence")
    case_show.add_argument("case", help="case ID or name")

    case_verify = case_sub.add_parser(
        "verify", help="re-hash stored evidence files to verify integrity"
    )
    case_verify.add_argument("case", help="case ID or name")

    case_export = case_sub.add_parser("export", help="export verifiable JSON evidence manifest")
    case_export.add_argument("case", help="case ID or name")
    case_export.add_argument("--out", metavar="FILE", default=None, help="write manifest JSON to FILE")

    case_close = case_sub.add_parser("close", help="mark a forensic case as CLOSED")
    case_close.add_argument("case", help="case ID or name")

    logs_parser = sub.add_parser("logs", help="least-privilege system, auth, and audit logs")
    logs_sub = logs_parser.add_subparsers(dest="logs_action", metavar="<action>")

    logs_list = logs_sub.add_parser("list", help="inspect recent log entries")
    logs_list.add_argument(
        "--source",
        choices=("all", "system", "auth", "events", "file"),
        default="all",
        help="log source scope (default: all)",
    )
    logs_list.add_argument("--file", metavar="PATH", default=None, help="custom log file path")
    logs_list.add_argument("--severity", default=None, help="CRITICAL/ERROR/WARNING/INFO")
    logs_list.add_argument("--query", default=None, help="case-insensitive keyword filter")
    logs_list.add_argument("--anomalies-only", action="store_true", help="show flagged anomalies only")
    logs_list.add_argument("--limit", type=int, default=40, help="max lines to show (default: 40)")

    logs_sub.add_parser("sources", help="check which least-privilege log sources are readable")

    logs_attach = logs_sub.add_parser(
        "attach", help="snapshot filtered logs, hash read-only, and attach to a Forensics case"
    )
    logs_attach.add_argument("--case", required=True, metavar="NAME", help="target Forensics case")
    logs_attach.add_argument(
        "--source",
        choices=("all", "system", "auth", "events", "file"),
        default="all",
        help="log source scope (default: all)",
    )
    logs_attach.add_argument("--file", metavar="PATH", default=None, help="custom log file path")
    logs_attach.add_argument("--severity", default=None, help="CRITICAL/ERROR/WARNING/INFO")
    logs_attach.add_argument("--query", default=None, help="case-insensitive keyword filter")
    logs_attach.add_argument("--anomalies-only", action="store_true", help="attach flagged anomalies only")
    logs_attach.add_argument("--limit", type=int, default=60, help="max lines to snapshot")
    logs_attach.add_argument("--out", metavar="FILE", default=None, help="custom snapshot output path")
    logs_attach.add_argument("--notes", default="", help="optional provenance notes")

    return parser


def _format_uptime(seconds: float) -> str:
    days, rem = divmod(int(seconds), 86400)
    hours, rem = divmod(rem, 3600)
    return f"{days}d {hours}h {rem // 60}m"


def _cmd_info(settings: Settings, log_file: Path | None) -> int:
    db = ShadowTermDB(settings.database_path)
    print(f"ShadowTerm {__version__}")
    print(f"config      : {settings.source}")
    print(f"refresh     : {settings.refresh_seconds} s")
    print(f"log level   : {settings.log_level}")
    print(f"log file    : {log_file if log_file else 'unavailable (cannot write log directory)'}")
    print(f"database    : {db.path}")
    core = load_core()
    if core is None:
        print("C core      : not built (run `make`)")
        print("uptime      : unavailable")
        return 0
    print(f"C core      : {core.version} ({core.path})")
    try:
        print(f"uptime (C)  : {_format_uptime(core.uptime_seconds())}")
    except OSError as exc:
        print(f"uptime (C)  : unavailable ({exc.strerror})")
    return 0


def _cmd_syswatch(top: int) -> int:
    if top < 1:
        print("shadowterm: --top must be at least 1", file=sys.stderr)
        return 2
    monitor = SysWatchMonitor()
    snapshot = monitor.collect(process_limit=top, prime_delay=0.1)
    print(format_detail_report(snapshot, plain=True))
    return 0


def _cmd_netwatch(settings: Settings, iface: str | None) -> int:
    monitor = NetWatchMonitor(
        enabled=settings.netwatch_enabled,
        default_interface=settings.netwatch_interface,
        allowed_interfaces=settings.netwatch_allowed_interfaces,
    )
    snapshot = monitor.collect(interface=iface, prime_delay=0.1)
    print(format_netwatch_detail_report(snapshot))
    if iface and snapshot.selected is None:
        return 2
    return 0


def _cmd_threatwatch(args: argparse.Namespace, settings: Settings) -> int:
    db = ShadowTermDB(settings.database_path)
    mgr = ThreatWatchManager(db=db)
    action = getattr(args, "tw_action", None) or "list"

    if action == "sync":
        results = mgr.sync()
        print(format_sync_results(results))
        return 0 if any(r.ok for r in results) else 1
    if action == "search":
        items = mgr.list_items(query=args.query, limit=args.limit)
        print(
            format_threat_items_table(
                items,
                f"THREATWATCH SEARCH: '{args.query}'",
                db.path,
                "no matching cached ThreatWatch items",
            )
        )
        return 0

    items = mgr.list_items(
        severity=getattr(args, "severity", None),
        limit=getattr(args, "limit", 25),
    )
    print(
        format_threat_items_table(
            items,
            "THREATWATCH (Public Threat Intelligence)",
            db.path,
            "no items cached — run `shadowterm threatwatch sync`",
        )
    )
    return 0


def _cmd_darkwatch(args: argparse.Namespace, settings: Settings) -> int:
    db = ShadowTermDB(settings.database_path)
    mgr = DarkWatchManager(db=db)
    action = getattr(args, "dw_action", None) or "list"

    if action == "sync":
        results = mgr.sync()
        print(format_sync_results(results))
        return 0 if any(r.ok for r in results) else 1
    if action == "import":
        try:
            inserted = mgr.ingest_local_file(args.file)
        except Exception as exc:
            print(f"shadowterm: darkwatch import error: {exc}", file=sys.stderr)
            return 2
        print(f"Imported {inserted} DarkWatch research items from {args.file}")
        return 0
    if action == "search":
        items = mgr.list_items(query=args.query, limit=args.limit)
        print(
            format_threat_items_table(
                items,
                f"DARKWATCH SEARCH: '{args.query}'",
                db.path,
                "no matching cached DarkWatch items",
            )
        )
        return 0

    items = mgr.list_items(
        severity=getattr(args, "severity", None),
        limit=getattr(args, "limit", 25),
    )
    print(
        format_threat_items_table(
            items,
            "DARKWATCH (Published Dark-Web & Ransomware Research)",
            db.path,
            "no items cached — run `shadowterm darkwatch sync`",
        )
    )
    return 0


def _cmd_forensics(args: argparse.Namespace, settings: Settings) -> int:
    action = getattr(args, "forensics_action", None)
    if action is None:
        print("Usage: shadowterm forensics {hash <file> | case}", file=sys.stderr)
        return 2

    db = ShadowTermDB(settings.database_path)
    manager = ForensicsManager(db=db)

    if action == "hash":
        try:
            res, ev_row = manager.hash_and_optionally_register(
                target=args.target,
                case_name=args.case,
                notes=args.notes,
            )
        except (OSError, ValueError) as exc:
            print(f"shadowterm: forensics error: {exc}", file=sys.stderr)
            return 2
        print(format_hash_output(res, evidence_row=ev_row, case_name=args.case))
        return 0

    if action == "case":
        case_action = getattr(args, "case_action", None) or "list"
        if case_action == "list":
            print(format_cases_list(db.list_cases(), db.path))
            return 0
        if case_action == "create":
            try:
                created = db.create_case(args.name, notes=args.notes)
            except Exception as exc:
                print(f"shadowterm: could not create case: {exc}", file=sys.stderr)
                return 2
            print(f"Created case #{created['id']}: {created['name']} ({created['created_at']})")
            return 0
        if case_action == "show":
            case_row = db.get_case(args.case)
            if case_row is None:
                print(f"shadowterm: case not found: {args.case}", file=sys.stderr)
                return 2
            print(format_case_detail(case_row, db.list_evidence(case_id=case_row["id"])))
            return 0
        if case_action == "verify":
            try:
                case_row, report = manager.verify_case_evidence(args.case)
            except KeyError as exc:
                print(f"shadowterm: {exc}", file=sys.stderr)
                return 2
            print(f"Integrity Verification — Case #{case_row['id']}: {case_row['name']}")
            failures = 0
            if not report:
                print("  (no evidence registered in this case)")
                return 0
            for item in report:
                if item["status"] != "MATCH":
                    failures += 1
                print(f"  [{item['status']:<8}] {item['file_name']} ({item['sha256']})")
            return 1 if failures else 0
        if case_action == "export":
            try:
                manifest, dest = manager.export_manifest(args.case, out_path=args.out)
            except KeyError as exc:
                print(f"shadowterm: {exc}", file=sys.stderr)
                return 2
            if dest is not None:
                print(f"Exported manifest ({manifest['evidence_count']} items) to {dest}")
            else:
                print(json.dumps(manifest, indent=2))
            return 0
        if case_action == "close":
            closed = db.close_case(args.case)
            if closed is None:
                print(f"shadowterm: case not found: {args.case}", file=sys.stderr)
                return 2
            print(f"Closed case #{closed['id']}: {closed['name']}")
            return 0

    print("Usage: shadowterm forensics {hash <file> | case}", file=sys.stderr)
    return 2


def _cmd_logs(args: argparse.Namespace, settings: Settings) -> int:
    db = ShadowTermDB(settings.database_path)
    mgr = LogWatchManager(db=db)
    action = getattr(args, "logs_action", None) or "list"

    if action == "sources":
        print(format_source_status_report(mgr.probe_sources()))
        return 0

    scope = getattr(args, "source", "all")
    file_path = getattr(args, "file", None)
    severity = getattr(args, "severity", None)
    query = getattr(args, "query", None)
    anomalies_only = bool(getattr(args, "anomalies_only", False))
    limit = int(getattr(args, "limit", 40))

    try:
        entries = mgr.collect(
            scope=scope,
            file_path=file_path,
            severity=severity,
            query=query,
            anomalies_only=anomalies_only,
            limit=limit,
        )
    except (OSError, ValueError) as exc:
        print(f"shadowterm: logwatch error: {exc}", file=sys.stderr)
        return 2

    if action == "attach":
        try:
            dest, hash_res, ev_row = mgr.attach_to_forensics_case(
                case_name=args.case,
                entries=entries,
                scope=scope,
                out_path=args.out,
                notes=args.notes,
            )
        except (OSError, ValueError) as exc:
            print(f"shadowterm: logwatch attach error: {exc}", file=sys.stderr)
            return 2
        print(f"Snapshot : {dest}")
        print(f"Entries  : {len(entries)}")
        print(f"SHA-256  : {hash_res.sha256}")
        print(f"Recorded : Case '{args.case}' (Evidence #{ev_row['id']})")
        return 0

    print(format_log_entries_table(entries, scope=scope))
    return 0


def _dispatch_command(
    args: argparse.Namespace, settings: Settings, log_file: Path | None
) -> int:
    cmd = args.command

    if cmd is None:
        try:
            from .interface.dashboard import launch_tui
        except ImportError as exc:
            print(
                f"shadowterm: TUI dependency missing ({exc}). Run `pip install -e .`",
                file=sys.stderr,
            )
            return 1
        return launch_tui(settings=settings, log_file=log_file)

    if cmd == "info":
        return _cmd_info(settings, log_file)

    if cmd == "syswatch":
        return _cmd_syswatch(top=args.top)

    if cmd == "netwatch":
        return _cmd_netwatch(settings, iface=args.iface)

    if cmd == "threatwatch":
        return _cmd_threatwatch(args, settings)

    if cmd == "darkwatch":
        return _cmd_darkwatch(args, settings)

    if cmd == "forensics":
        return _cmd_forensics(args, settings)

    if cmd == "logs":
        return _cmd_logs(args, settings)

    print(f"shadowterm: unknown command: {cmd}", file=sys.stderr)
    return 2


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        settings = load_settings(args.config)
    except ConfigError as exc:
        print(f"shadowterm: config error: {exc}", file=sys.stderr)
        return 2

    log_file = setup_logging(settings.log_level)
    log.info("start command=%s config=%s", args.command, settings.source)

    return _dispatch_command(args, settings, log_file)
