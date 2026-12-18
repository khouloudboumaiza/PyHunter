"""Interface en ligne de commande (sortie enrichie avec rich)."""
import argparse
import os
import sys
from pathlib import Path

from rich.console import Console
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Table

from pyhunter import __version__
from pyhunter.detect.engine import RuleError, load_rules, run
from pyhunter.enrich.cache import Cache
from pyhunter.enrich.virustotal import VirusTotal
from pyhunter.normalize import normalize
from pyhunter.report.html import write_html
from pyhunter.report.json_report import build_report, write_json
from pyhunter.report.navigator import write_navigator

DEFAULT_RULES = Path(__file__).resolve().parent.parent / "rules"

SEVERITY_STYLE = {"critique": "bold white on red", "haute": "bold black on dark_orange",
                  "moyenne": "bold black on yellow", "faible": "bold white on green"}

console = Console()


def build_parser():
    p = argparse.ArgumentParser(prog="pyhunter", description="Analyse de PCAP et de journaux (labo).")
    p.add_argument("--version", action="version", version="pyhunter " + __version__)
    sub = p.add_subparsers(dest="command", required=True)

    a = sub.add_parser("analyze", help="analyser des traces")
    a.add_argument("--pcap", help="capture réseau .pcap")
    a.add_argument("--auth", help="journal d'authentification auth.log")
    a.add_argument("--evtx", help="journal Windows .evtx")
    a.add_argument("--rules", default=str(DEFAULT_RULES), help="dossier ou fichier de règles YAML")
    a.add_argument("--out", default="report", help="dossier de sortie")
    a.add_argument("--year", type=int, help="année de l'auth.log (absente des lignes syslog)")
    a.add_argument("--offline", action="store_true", help="enrichissement depuis le cache uniquement")
    a.add_argument("--cache", default=".pyhunter_cache.sqlite", help="fichier de cache")
    a.add_argument("--vt-delay", type=float, default=15.0, help="délai entre appels VirusTotal (s)")
    a.add_argument("--webhook-url", help="URL de webhook SOAR (Shuffle/TheHive) recevant les alertes")
    a.add_argument("--webhook-timeout", type=float, default=5.0, help="délai max pour le webhook (s)")
    a.add_argument("--no-color", action="store_true", help="désactive les couleurs (sortie texte simple)")

    g = sub.add_parser("gen-data", help="générer des données de labo synthétiques")
    g.add_argument("--out", default="data")
    g.add_argument("--year", type=int, default=2026)
    return p


def cmd_gen(args):
    pcap, auth = __import__("pyhunter.datagen", fromlist=["generate"]).generate(args.out, args.year)
    console.print("[bold green]Données générées :[/bold green]\n  %s\n  %s" % (pcap, auth))
    return 0


def _read_inputs(args):
    events, inputs = [], []
    if args.pcap:
        from pyhunter.ingest.pcap_reader import read_pcap
        events += read_pcap(args.pcap)
        inputs.append(os.path.basename(args.pcap))
    if args.auth:
        from pyhunter.ingest.authlog_reader import read_authlog
        events += read_authlog(args.auth, args.year)
        inputs.append(os.path.basename(args.auth))
    if args.evtx:
        from pyhunter.ingest.evtx_reader import read_evtx
        events += read_evtx(args.evtx)
        inputs.append(os.path.basename(args.evtx))
    return normalize(events), inputs


def _enrich_alerts(alerts, cache_path, api_key, offline, delay, progress_console):
    cache = Cache(cache_path)
    vt = VirusTotal(api_key=api_key, cache=cache, offline=offline, delay=delay)
    to_lookup = []
    seen = set()
    for alert in alerts:
        for ioc in alert["iocs"]:
            key = "%s:%s" % (ioc["type"], ioc["value"])
            if key not in seen:
                seen.add(key)
                to_lookup.append((key, ioc["type"], ioc["value"]))

    enrichment = {}
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                 BarColumn(), TimeElapsedColumn(), console=progress_console, transient=True) as progress:
        task = progress.add_task("Enrichissement VirusTotal", total=max(len(to_lookup), 1))
        for key, ioc_type, value in to_lookup:
            enrichment[key] = vt.lookup(ioc_type, value)
            progress.advance(task)
    cache.close()
    return enrichment


def _hhmmss(iso):
    return iso[11:19] if len(iso) >= 19 else iso


def _print_alert_table(alerts):
    table = Table(title="Alertes détectées", show_lines=False, expand=True)
    table.add_column("Règle", no_wrap=True)
    table.add_column("Sévérité", no_wrap=True, justify="center")
    table.add_column("Source IP", no_wrap=True)
    table.add_column("Début", no_wrap=True)
    table.add_column("Fin", no_wrap=True)
    table.add_column("Mesure")
    table.add_column("ATT&CK", no_wrap=True)
    for a in alerts:
        style = SEVERITY_STYLE.get(a["severite"], "")
        sev_text = "[%s]%s[/%s]" % (style, a["severite"].upper(), style)
        table.add_row(a["rule_id"], sev_text, a["src_ip"], _hhmmss(a["start_iso"]), _hhmmss(a["end_iso"]),
                     "%s=%d" % (a["metric"], a["value"]), a["attack"])
    console.print(table)
    console.print()
    for a in alerts:
        console.print("  [bold]%s[/bold] : %s" % (a["rule_id"], a["titre"]))
        if a["note"]:
            console.print("    [italic]! %s[/italic]" % a["note"])


def _print_incidents(incidents):
    console.print()
    console.print("[bold]Incidents corrélés[/bold] (par hôte, le long de la kill chain) :")
    for inc in incidents:
        style = SEVERITY_STYLE.get(inc["severite"], "")
        flag = "  [bold red]<< KILL CHAIN COMPLÈTE[/bold red]" if inc["kill_chain_complete"] else ""
        console.print("  [%s]%s[/%s] [bold]%s[/bold] (%s) : %s%s"
                     % (style, inc["severite"].upper(), style, inc["incident_id"],
                        inc["src_ip"], " → ".join(inc["phases"]), flag))


def cmd_analyze(args):
    out_console = Console(no_color=args.no_color)
    global console
    console = out_console

    if not (args.pcap or args.auth or args.evtx):
        console.print("[bold red]Erreur :[/bold red] fournir au moins --pcap, --auth ou --evtx")
        return 2
    for label, path in (("pcap", args.pcap), ("auth", args.auth), ("evtx", args.evtx)):
        if path and not os.path.isfile(path):
            console.print("[bold red]Erreur :[/bold red] fichier --%s introuvable : %s" % (label, path))
            return 2

    events, inputs = _read_inputs(args)

    try:
        rules = load_rules(args.rules)
    except (RuleError, OSError) as exc:
        console.print("[bold red]Erreur de règles :[/bold red] %s" % exc)
        return 2
    alerts = run(events, rules)

    enrichment = _enrich_alerts(alerts, args.cache, os.environ.get("VT_API_KEY"), args.offline,
                                args.vt_delay, console)

    report = build_report(alerts, enrichment, {"inputs": inputs, "events": len(events),
                                               "rules": [r["id"] for r in rules],
                                               "offline": args.offline})
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    write_json(report, out / "report.json")
    write_html(report, out / "report.html")
    write_navigator(report, out / "navigator_layer.json")

    console.print("[bold]%d[/bold] événements, [bold]%d[/bold] règles, [bold]%d[/bold] alertes"
                 % (len(events), len(rules), len(alerts)))
    if alerts:
        _print_alert_table(alerts)
    if report["incidents"]:
        _print_incidents(report["incidents"])
    console.print("Rapports : [cyan]%s[/cyan], [cyan]%s[/cyan], [cyan]%s[/cyan]"
                 % (out / "report.json", out / "report.html", out / "navigator_layer.json"))

    if args.webhook_url:
        from pyhunter.soar import send_webhook
        result = send_webhook(report, args.webhook_url, timeout=args.webhook_timeout)
        if result["sent"]:
            console.print("[bold green]SOAR :[/bold green] %d alerte(s) envoyée(s) à %s"
                         % (result["alerts_sent"], args.webhook_url))
        else:
            console.print("[bold yellow]SOAR :[/bold yellow] échec de l'envoi (%s : %s)"
                         % (result["status"], result.get("detail", result.get("http_code", ""))))
    return 0


def main(argv=None):
    args = build_parser().parse_args(argv)
    return cmd_gen(args) if args.command == "gen-data" else cmd_analyze(args)
