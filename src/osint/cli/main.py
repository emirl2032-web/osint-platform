"""The ``osint`` command-line interface.

    osint investigate example.com           passive recon, pretty summary
    osint investigate report.txt --type file  IOC triage of a file
    osint plugins                            list installed plugins
    osint plugins info dns                   inspect one plugin
    osint workflow run domain-recon acme.com run a workflow / template
    osint search "acme"                      full-text search saved investigations
    osint archive example.com                Wayback snapshot summary
    osint report run.json -f html -o r.html  render a saved run
    osint serve                              start the REST API
    osint completions zsh                    print shell completion

Designed to be fast and to *fail safe*: passive by default, ``--active`` and
``--allow-subprocess`` are explicit opt-ins.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from osint import __version__
from osint.core import (
    Engine,
    Settings,
    Store,
    Workflow,
    WorkflowRunner,
    all_plugins,
    discover,
    template,
)
from osint.core.workflow import TEMPLATES
from osint.reporting import render, write_report

from . import style as S


def _settings(args: argparse.Namespace) -> Settings:
    s = Settings.load()
    if getattr(args, "offline", False):
        s.offline = True
    if getattr(args, "active", False):
        s.allow_active = True
    if getattr(args, "allow_subprocess", False):
        s.allow_subprocess = True
    if getattr(args, "allow_raw", False):
        s.allow_raw = True
    return s


def _split(arg: str | None) -> list[str] | None:
    return [x.strip() for x in arg.split(",") if x.strip()] if arg else None


# --------------------------------------------------------------------------- #
# investigate
# --------------------------------------------------------------------------- #
def cmd_investigate(args: argparse.Namespace) -> int:
    discover()
    settings = _settings(args)
    engine = Engine(settings)
    progress = S.Progress()

    print(S.header(f"investigate · {args.target}"))
    if settings.offline:
        print(S.kv("mode", S.c("offline (network disabled)", "yellow")))
    if args.active:
        print(S.kv("mode", S.c("active plugins ENABLED (opt-in)", "magenta")))

    result = engine.investigate_sync(
        args.target, entity_type=args.type, depth=args.depth,
        include=_split(args.include), exclude=_split(args.exclude),
        active=args.active, on_event=progress.event,
    )
    progress.finish()

    if args.save:
        store = Store(settings.db_path)
        inv = store.create_investigation(args.name or args.target, args.target)
        store.save_graph(inv, result.graph)
        print(S.kv("saved", f"investigation {S.c(inv, 'cyan')} → {settings.db_path}"))

    fmt = args.format
    if args.output:
        fmt = fmt or Path(args.output).suffix.lstrip(".")
        write_report(result, args.output, title=f"Investigation: {args.target}")
        print(S.kv("report", f"{fmt} → {args.output}"))
    elif fmt and fmt != "table":
        print(render(result, fmt))
    else:
        _print_summary(result)
    return 0


def _print_summary(result) -> None:
    stats = result.graph.stats()
    print(S.rule("summary"))
    print(S.kv("entities", S.c(str(stats["entities"]), "bold", "white")))
    print(S.kv("relationships", str(stats["edges"])))
    print(S.kv("evidence", str(stats["evidence"])))
    by = ", ".join(f"{S.c(str(n), 'cyan')} {t}"
                   for t, n in sorted(stats["by_type"].items(), key=lambda kv: -kv[1]))
    print(S.kv("breakdown", by))
    if result.skipped:
        print(S.kv("skipped", S.c(", ".join(result.skipped), "grey")))

    ents = sorted(result.graph.entities.values(),
                  key=lambda e: (e.type, -e.confidence, e.value))
    shown = [e for e in ents if e.type != result.target.type or e.value != result.target.value]
    print(S.rule("entities"))
    print(S.table(
        ["type", "value", "conf", "source"],
        [[e.type, (e.value[:54] + "…") if len(e.value) > 55 else e.value,
          e.confidence_label, e.source.split(",")[0]] for e in shown[:40]],
    ))
    if len(shown) > 40:
        print(S.c(f"  … and {len(shown) - 40} more (use -f json/html for all)", "grey"))

    ev = list(result.graph.evidence.values())
    if ev:
        print(S.rule("evidence"))
        for item in ev[:12]:
            src = S.c(f"[{item.source_plugin}]", "magenta")
            print(f"  {src} {item.summary}")


# --------------------------------------------------------------------------- #
# plugins
# --------------------------------------------------------------------------- #
def cmd_plugins(args: argparse.Namespace) -> int:
    discover()
    plugins = all_plugins()
    if args.name:
        cls = plugins.get(args.name)
        if not cls:
            print(S.fail(f"no plugin named '{args.name}'"))
            return 1
        m = cls.meta
        print(S.header(f"plugin · {m.name}"))
        print(S.kv("version", m.version))
        print(S.kv("author", m.author))
        print(S.kv("category", m.category))
        print(S.kv("description", m.description))
        print(S.kv("inputs", ", ".join(i.type for i in m.inputs)))
        print(S.kv("outputs", ", ".join(o.type for o in m.outputs)))
        print(S.kv("permissions", ", ".join(p.value for p in m.permissions) or "none"))
        posture = S.c("active (opt-in)", "magenta") if m.active else S.c("passive", "green")
        print(S.kv("posture", posture))
        print(S.kv("rate limit", f"{m.rate_limit.per_second or m.rate_limit.per_minute or '∞'} "
                                  f"/ concurrency {m.rate_limit.concurrency}"))
        print(S.kv("tags", ", ".join(m.tags)))
        return 0

    print(S.header(f"plugins · {len(plugins)} installed"))
    print(S.table(
        ["name", "ver", "category", "posture", "inputs"],
        [[m.meta.name, m.meta.version, m.meta.category,
          "active" if m.meta.active else "passive",
          ",".join(i.type for i in m.meta.inputs)]
         for m in sorted(plugins.values(), key=lambda c: c.meta.name)],
    ))
    return 0


# --------------------------------------------------------------------------- #
# workflow
# --------------------------------------------------------------------------- #
def cmd_workflow(args: argparse.Namespace) -> int:
    discover()
    if args.wf_action == "templates":
        print(S.header("workflow templates"))
        print(S.table(["name", "steps", "description"],
                      [[k, len(v["steps"]), v["description"]] for k, v in TEMPLATES.items()]))
        return 0
    if args.wf_action == "show":
        wf = template(args.workflow) if args.workflow in TEMPLATES else Workflow.from_file(args.workflow)
        print(wf.to_yaml())
        return 0
    if args.wf_action == "run":
        settings = _settings(args)
        runner = WorkflowRunner(Engine(settings))
        wf = template(args.workflow) if args.workflow in TEMPLATES else Workflow.from_file(args.workflow)
        print(S.header(f"workflow · {wf.name} → {args.target}"))
        progress = S.Progress()
        run = runner.run_sync(wf, args.target, on_event=progress.event)
        progress.finish()
        print(S.rule("steps"))
        print(S.table(["step", "entities", "edges", "errors"],
                      [[sid, c["entities"], c["edges"], c["errors"]]
                       for sid, c in run.step_results.items()]))
        print(S.kv("total", f"{run.graph.stats()['entities']} entities"))
        if args.output:
            write_report(run, args.output, title=f"Workflow: {wf.name}")
            print(S.kv("report", args.output))
        return 0
    return 1


# --------------------------------------------------------------------------- #
# search / archive / ioc / report / graph / serve / completions
# --------------------------------------------------------------------------- #
def cmd_search(args: argparse.Namespace) -> int:
    settings = _settings(args)
    store = Store(settings.db_path)
    hits = store.search(args.query)
    if not hits:
        print(S.warn("no matches"))
        return 0
    print(S.header(f"search · {args.query} ({len(hits)} hits)"))
    for h in hits:
        print(f"  {S.c(h.get('kind',''), 'magenta')} {h.get('snippet','')}")
    return 0


def cmd_archive(args: argparse.Namespace) -> int:
    discover()
    engine = Engine(_settings(args))
    print(S.header(f"archive · {args.target}"))
    res = engine.investigate_sync(args.target, include=["wayback"])
    data = next((r.data for r in res.results if r.plugin == "wayback"), {})
    snaps = data.get("snapshots", {})
    if not snaps:
        print(S.warn("no snapshots found (or offline)"))
        return 0
    print(S.kv("snapshots", str(snaps.get("count"))))
    print(S.kv("first seen", str(snaps.get("first"))))
    print(S.kv("last seen", str(snaps.get("last"))))
    print(S.kv("status codes", json.dumps(snaps.get("status_codes", {}))))
    return 0


def cmd_ioc(args: argparse.Namespace) -> int:
    discover()
    src = sys.stdin.read() if args.input == "-" else None
    engine = Engine(Settings(offline=True))
    if src is not None:
        res = engine.investigate_sync(src, entity_type="text")
    else:
        res = engine.investigate_sync(args.input, entity_type="file")
    if args.format == "json":
        print(render(res, "json"))
        return 0
    print(S.header("IOC extraction"))
    by = res.graph.stats()["by_type"]
    print(S.table(["type", "count"], [[t, n] for t, n in by.items() if t != "text"]))
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    data = json.loads(Path(args.input).read_text())
    if args.output:
        write_report(data, args.output)
        print(S.kv("written", args.output))
    else:
        print(render(data, args.format or "md"))
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    from osint.api.server import serve
    discover()
    serve(host=args.host, port=args.port, settings=_settings(args))
    return 0


def cmd_completions(args: argparse.Namespace) -> int:
    from .completions import completion_script
    print(completion_script(args.shell))
    return 0


def cmd_version(args: argparse.Namespace) -> int:
    print(f"osint-platform {__version__}")
    return 0


# --------------------------------------------------------------------------- #
# security toolkit: scan / sniff / intel
# --------------------------------------------------------------------------- #
def cmd_scan(args: argparse.Namespace) -> int:
    from osint.core.authz import authorization_notice, is_private_or_local
    from osint.plugins.port_scan import parse_ports, scan_host

    print(S.header(f"scan · {args.target}"))
    print(S.c("  " + authorization_notice(), "yellow"))
    if not args.yes and not is_private_or_local(args.target):
        print(S.warn("Target is not a private/local address. Re-run with "
                     "--yes to confirm you are authorized to scan it."))
        return 2

    ports = parse_ports(args.ports)
    if args.syn:
        result = _syn_scan(args.target, ports, args.timeout)
        if result is None:
            return 1
    else:
        result = asyncio.run(scan_host(
            args.target, ports, timeout=args.timeout,
            concurrency=args.concurrency))

    print(S.kv("ip", result.ip))
    print(S.kv("scanned", f"{result.scanned} ports in {result.duration_ms} ms"))
    print(S.kv("os guess", result.os_guess))
    if result.open_ports:
        print(S.rule("open ports"))
        print(S.table(
            ["port", "service", "product / banner"],
            [[S.c(f"{p.port}/tcp", "green"), p.service,
              (p.product or p.banner[:46] or "—")] for p in result.open_ports]))
    else:
        print(S.warn("no open ports found"))
    if args.output:
        Path(args.output).write_text(json.dumps({
            "host": result.host, "ip": result.ip, "os_guess": result.os_guess,
            "open_ports": [vars(p) for p in result.open_ports],
        }, indent=2))
        print(S.kv("saved", args.output))
    return 0


def _syn_scan(host: str, ports: list[int], timeout: float):
    """Optional SYN/stealth scan via scapy (needs root). Returns None on failure."""
    try:
        from scapy.layers.inet import IP, TCP  # type: ignore
        from scapy.sendrecv import sr1  # type: ignore
    except ImportError:
        print(S.fail("SYN scan needs scapy:  pip install 'osint-platform[scan]'"))
        print(S.c("  (and root/sudo). Without it, drop --syn for a TCP scan.", "grey"))
        return None
    import socket
    import time

    from osint.plugins.port_scan import COMMON_PORTS, PortResult, ScanResult, guess_os
    try:
        ip = socket.gethostbyname(host)
    except OSError:
        ip = host
    t0 = time.perf_counter()
    open_ports = []
    for port in ports:
        resp = sr1(IP(dst=ip) / TCP(dport=port, flags="S"), timeout=timeout,
                   verbose=0)
        if resp is not None and resp.haslayer(TCP) and resp[TCP].flags == 0x12:
            open_ports.append(PortResult(port=port, service=COMMON_PORTS.get(
                port, "unknown")))
            sr1(IP(dst=ip) / TCP(dport=port, flags="R"), timeout=0.3, verbose=0)
    return ScanResult(host=host, ip=ip, open_ports=open_ports, scanned=len(ports),
                      duration_ms=int((time.perf_counter() - t0) * 1000),
                      os_guess=guess_os(open_ports))


def cmd_sniff(args: argparse.Namespace) -> int:
    import time

    from osint.capture import (
        CaptureStats,
        available_backends,
        choose_backend,
        stream,
    )
    from osint.core.authz import authorization_notice

    backend = choose_backend(args.backend)
    if backend is None:
        print(S.fail("No packet-capture backend available."))
        print(S.kv("detected", json.dumps(available_backends())))
        print("  Install one:  brew install wireshark   (gives 'tshark')")
        print("                apt install tshark        (Linux)")
        print("                pip install 'osint-platform[scan]'   (scapy)")
        return 1
    if not (args.allow_raw or _settings(args).allow_raw):
        print(S.warn("Packet capture is gated. Re-run with --allow-raw "
                     "(and likely sudo/root)."))
        return 2

    print(S.header(f"sniff · {backend} · {args.interface or 'default interface'}"))
    print(S.c("  " + authorization_notice(), "yellow"))
    if args.proto:
        print(S.kv("filter", args.proto))
    print(S.c("  capturing… press Ctrl-C to stop\n", "grey"))

    stats = CaptureStats()

    async def run() -> None:
        deadline = time.monotonic() + args.duration if args.duration else None
        async for pkt in stream(args.interface, proto=args.proto,
                                count=args.count, backend=args.backend):
            stats.update(pkt)
            if not args.quiet:
                print("  " + pkt.summary())
            if deadline and time.monotonic() > deadline:
                break

    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        pass
    except RuntimeError as e:
        print(S.fail(str(e)))
        return 1
    _print_capture_summary(stats)
    return 0


def _print_capture_summary(stats) -> None:
    s = stats.summary()
    print(S.rule("capture summary"))
    print(S.kv("packets", str(s["packets"])))
    print(S.kv("bytes", str(s["bytes"])))
    if s["by_protocol"]:
        print(S.kv("by protocol", ", ".join(f"{k}:{v}" for k, v in
                                             s["by_protocol"].items())))
    if s["top_sources"]:
        print(S.rule("top talkers"))
        print(S.table(["source IP", "packets"],
                      [[ip, n] for ip, n in s["top_sources"][:8]]))
    if s["top_ports"]:
        print(S.kv("top dst ports", ", ".join(f"{p}({n})" for p, n in
                                               s["top_ports"][:8])))
    if s["active_macs"]:
        print(S.kv("active MACs", str(len(s["active_macs"]))))


def cmd_intel(args: argparse.Namespace) -> int:
    discover()
    engine = Engine(_settings(args))
    print(S.header(f"intel · {args.target}"))
    result = engine.investigate_sync(
        args.target, include=["shodan", "virustotal"], active=False)
    ran = result.plugins_run
    if not ran:
        print(S.warn("threat-intel plugins skipped (set SHODAN_API_KEY / VT_API_KEY)"))
    for r in result.results:
        if r.data:
            print(S.rule(r.plugin))
            print("  " + json.dumps(r.data, indent=2).replace("\n", "\n  "))
    _print_summary(result)
    return 0


def cmd_menu(args: argparse.Namespace) -> int:
    """A simple interactive menu for the security toolkit."""
    items = [
        ("investigate a target (passive OSINT)", "investigate"),
        ("extract IOCs from a file", "ioc"),
        ("port scan a host (active)", "scan"),
        ("sniff network traffic (needs root)", "sniff"),
        ("threat-intel lookup (Shodan/VT)", "intel"),
        ("list plugins", "plugins"),
        ("quit", "quit"),
    ]
    while True:
        print(S.header("osint · menu"))
        for i, (label, _) in enumerate(items, 1):
            print(f"  {S.c(str(i), 'cyan')}. {label}")
        try:
            choice = input(S.c("\n  choose> ", "grey")).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if not choice.isdigit() or not (1 <= int(choice) <= len(items)):
            continue
        cmd = items[int(choice) - 1][1]
        if cmd == "quit":
            return 0
        if cmd in ("plugins",):
            main([cmd])
            continue
        target = input(S.c(f"  {cmd} target> ", "grey")).strip()
        if not target:
            continue
        argv = [cmd, target] + (["--active"] if cmd in ("scan", "intel") else [])
        if cmd == "scan":
            argv.append("--yes")
        try:
            main(argv)
        except SystemExit:
            pass


# --------------------------------------------------------------------------- #
# help
# --------------------------------------------------------------------------- #
_BANNER = r"""
   ___  ____ ___ _   _ _____
  / _ \/ ___|_ _| \ | |_   _|
 | | | \___ \| ||  \| | | |
 | |_| |___) | || |\  | | |
  \___/|____/___|_| \_| |_|
"""

# (command, one-line description) — the single source of truth for `osint help`.
_COMMAND_HELP: list[tuple[str, str]] = [
    ("investigate", "Run passive recon on a target (domain, IP, URL, email, username, text)"),
    ("ioc", "Extract indicators (IPs, domains, hashes, CVEs, wallets…) from a file or stdin"),
    ("scan", "Port-scan a host: open ports, service banners, OS guess (active, opt-in)"),
    ("sniff", "Capture & analyse live network traffic (tshark/scapy, needs root)"),
    ("intel", "Threat-intel lookup via Shodan / VirusTotal (needs API keys)"),
    ("plugins", "List installed modules — or 'plugins info <name>' to inspect one"),
    ("workflow", "Run reusable multi-step pipelines: run / show / templates"),
    ("archive", "Summarise a target's Wayback Machine history"),
    ("search", "Full-text search across saved investigations"),
    ("report", "Render a saved run.json to Markdown / HTML / CSV"),
    ("serve", "Start the local REST API"),
    ("menu", "Interactive menu (Kali-style) for the whole toolkit"),
    ("completions", "Print a shell completion script (bash / zsh / fish)"),
    ("version", "Show the installed version"),
    ("help", "Show this help — or 'osint help <command>' for one command"),
]

_EXAMPLES: list[tuple[str, str]] = [
    ("Footprint a domain (passive)", "osint investigate example.com"),
    ("…and save an HTML report", "osint investigate example.com -o report.html"),
    ("Triage a file for IOCs", "osint ioc suspicious.txt"),
    ("Port-scan your own lab host", "osint scan 192.168.1.10"),
    ("Sniff traffic on an interface", "sudo osint sniff -i en0 --proto tcp -c 200 --allow-raw"),
    ("Threat-intel on an IP", "osint intel 8.8.8.8"),
    ("Interactive menu", "osint menu"),
]


def cmd_help(args: argparse.Namespace) -> int:
    topic = getattr(args, "topic", None)
    if topic:
        # delegate to the subcommand's own --help (argparse prints & exits)
        build_parser().parse_args([topic, "--help"])
        return 0

    print(S.c(_BANNER, "cyan", "bold"))
    print(f"  {S.c('osint-platform', 'bold', 'white')} "
          f"{S.c('v' + __version__, 'grey')} — "
          "local-first, passive-by-default OSINT toolkit for your terminal.\n")
    print(S.c("  USAGE", "grey", "bold"))
    print(f"    {S.c('osint', 'cyan')} <command> [options]\n")

    print(S.c("  COMMANDS", "grey", "bold"))
    print(S.table(["command", "what it does"],
                  [[S.c(name, "cyan"), desc] for name, desc in _COMMAND_HELP]))

    print("\n" + S.c("  EXAMPLES", "grey", "bold"))
    for label, cmd in _EXAMPLES:
        print(f"    {S.c('$', 'grey')} {S.c(cmd, 'green')}")
        print(f"      {S.c(label, 'grey')}")

    print("\n" + S.c("  SAFETY", "grey", "bold"))
    print(f"    Passive by default. {S.c('--active', 'yellow')} enables intrusive "
          f"plugins; {S.c('--offline', 'yellow')} blocks all network access.")
    print("\n  Details for any command:  "
          + S.c("osint <command> --help", "cyan"))
    print("  Docs:  https://github.com/osint-platform/osint-platform\n")
    return 0


# --------------------------------------------------------------------------- #
# parser
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="osint",
        description="osint-platform — local-first, passive-by-default OSINT framework.",
    )
    p.add_argument("--version", action="version", version=f"osint-platform {__version__}")
    # Not required: bare `osint` prints the friendly help overview.
    sub = p.add_subparsers(dest="command", metavar="<command>")

    def add_common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--offline", action="store_true", help="disable all network access")
        sp.add_argument("--active", action="store_true",
                        help="enable active (intrusive) plugins — opt-in")
        sp.add_argument("--allow-subprocess", action="store_true",
                        help="permit polyglot/exec plugins")
        sp.add_argument("--allow-raw", action="store_true",
                        help="permit raw sockets / packet capture (needs root)")

    inv = sub.add_parser("investigate", help="run passive recon on a target")
    inv.add_argument("target")
    inv.add_argument("-t", "--type", help="entity type (auto-detected if omitted)")
    inv.add_argument("-d", "--depth", type=int, default=1, help="expansion depth")
    inv.add_argument("--include", help="only these plugins (comma-separated)")
    inv.add_argument("--exclude", help="skip these plugins (comma-separated)")
    inv.add_argument("-f", "--format", choices=["table", "json", "md", "html", "csv"],
                     default="table")
    inv.add_argument("-o", "--output", help="write a report to this path")
    inv.add_argument("--save", action="store_true", help="persist to the local DB")
    inv.add_argument("--name", help="investigation name (with --save)")
    add_common(inv)
    inv.set_defaults(func=cmd_investigate)

    pl = sub.add_parser("plugins", help="list or inspect plugins")
    pl.add_argument("subcmd", nargs="?", choices=["list", "info"], default="list")
    pl.add_argument("name", nargs="?", help="plugin name (for info)")
    pl.set_defaults(func=cmd_plugins)

    wf = sub.add_parser("workflow", help="run / manage workflows")
    wfsub = wf.add_subparsers(dest="wf_action", required=True)
    wfsub.add_parser("templates", help="list built-in templates").set_defaults(func=cmd_workflow)
    wshow = wfsub.add_parser("show", help="print a workflow as YAML")
    wshow.add_argument("workflow")
    wshow.set_defaults(func=cmd_workflow)
    wrun = wfsub.add_parser("run", help="run a workflow or template")
    wrun.add_argument("workflow", help="template name or path to .yaml/.json")
    wrun.add_argument("target")
    wrun.add_argument("-o", "--output")
    add_common(wrun)
    wrun.set_defaults(func=cmd_workflow)

    sc = sub.add_parser("search", help="full-text search saved investigations")
    sc.add_argument("query")
    sc.set_defaults(func=cmd_search)

    ar = sub.add_parser("archive", help="Wayback Machine snapshot summary")
    ar.add_argument("target")
    add_common(ar)
    ar.set_defaults(func=cmd_archive)

    ic = sub.add_parser("ioc", help="extract IOCs from a file or stdin ('-')")
    ic.add_argument("input")
    ic.add_argument("-f", "--format", choices=["table", "json"], default="table")
    ic.set_defaults(func=cmd_ioc)

    rp = sub.add_parser("report", help="render a saved run (.json) to md/html/csv")
    rp.add_argument("input")
    rp.add_argument("-f", "--format", choices=["md", "html", "csv", "json"])
    rp.add_argument("-o", "--output")
    rp.set_defaults(func=cmd_report)

    sv = sub.add_parser("serve", help="start the REST API")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8787)
    add_common(sv)
    sv.set_defaults(func=cmd_serve)

    # --- security toolkit ------------------------------------------------- #
    scan = sub.add_parser("scan", help="active port scan of a host (opt-in)")
    scan.add_argument("target")
    scan.add_argument("-p", "--ports", default="top",
                      help="ports: 'top', 'all', '1-1024', or '22,80,443'")
    scan.add_argument("--timeout", type=float, default=1.0)
    scan.add_argument("--concurrency", type=int, default=200)
    scan.add_argument("--syn", action="store_true",
                      help="SYN/stealth scan (needs scapy + root)")
    scan.add_argument("--yes", action="store_true",
                      help="confirm you are authorized to scan a public target")
    scan.add_argument("-o", "--output", help="write results as JSON")
    add_common(scan)
    scan.set_defaults(func=cmd_scan)

    sniff = sub.add_parser("sniff", help="capture & analyse network traffic")
    sniff.add_argument("-i", "--interface", help="interface (e.g. en0, eth0)")
    sniff.add_argument("--proto", choices=["tcp", "udp", "icmp"],
                       help="filter by protocol")
    sniff.add_argument("-c", "--count", type=int, default=0,
                       help="stop after N packets (0 = until Ctrl-C)")
    sniff.add_argument("--duration", type=float, default=0,
                       help="stop after N seconds")
    sniff.add_argument("--backend", choices=["auto", "tshark", "scapy", "raw"],
                       default="auto")
    sniff.add_argument("--quiet", action="store_true",
                       help="only show the summary, not each packet")
    add_common(sniff)
    sniff.set_defaults(func=cmd_sniff)

    intel = sub.add_parser("intel", help="threat-intel lookup (Shodan/VirusTotal)")
    intel.add_argument("target")
    add_common(intel)
    intel.set_defaults(func=cmd_intel)

    sub.add_parser("menu", help="interactive menu").set_defaults(func=cmd_menu)

    cp = sub.add_parser("completions", help="print shell completion script")
    cp.add_argument("shell", choices=["bash", "zsh", "fish"])
    cp.set_defaults(func=cmd_completions)

    vp = sub.add_parser("version", help="show the installed version")
    vp.set_defaults(func=cmd_version)

    hp = sub.add_parser("help", help="show an overview of all commands")
    hp.add_argument("topic", nargs="?", help="a command to show detailed help for")
    hp.set_defaults(func=cmd_help)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    # bare `osint` (no command) shows the friendly help overview
    if not getattr(args, "command", None):
        return cmd_help(args)
    # normalise `plugins info NAME` vs `plugins list`
    if args.command == "plugins" and args.subcmd == "list":
        args.name = None
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print(S.warn("interrupted"))
        return 130
    except Exception as e:  # noqa: BLE001
        print(S.fail(f"{type(e).__name__}: {e}"))
        return 1


if __name__ == "__main__":
    sys.exit(main())
