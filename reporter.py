# reporter.py - Colorized CLI display and multi-format report export

import json
import csv
import os
from datetime import datetime
from typing import List, Dict, Any

try:
    from colorama import init, Fore, Back, Style
    init(autoreset=True)
    HAS_COLOR = True
except ImportError:
    HAS_COLOR = False
    class _Stub:
        def __getattr__(self, _): return ""
    Fore = _Stub(); Back = _Stub(); Style = _Stub()

from config import OUTPUT_DIR, APP_VERSION

LEVEL_COLORS = {
    "HIGH":   Fore.RED    + Style.BRIGHT,
    "MEDIUM": Fore.YELLOW + Style.BRIGHT,
    "LOW":    Fore.GREEN,
    "NONE":   Fore.WHITE  + Style.DIM,
    "ERROR":  Fore.MAGENTA,
}


def _c(text: str, code: str) -> str:
    return f"{code}{text}{Style.RESET_ALL}" if HAS_COLOR else text


def print_banner():
    banner = r"""
  ___ ___  ____ __________________________________________ 
 /   |   \|    |   \      \__    ___/\_   _____/\______   \
/    ~    \    |   /   |   \|    |    |    __)_  |       _/
\    Y    /    |  /    |    \    |    |        \ |    |   \
 \___|_  /|______/\____|__  /____|   /_______  / |____|_  /
       \/                 \/                 \/         \/ 
    """
    print(_c(banner, Fore.CYAN + Style.BRIGHT))
    print(_c(f"  Hidden IP Camera Discovery on the Local Network  {APP_VERSION}", Fore.CYAN))
    print(_c("  Use responsibly. Only on authorized networks.\n", Fore.YELLOW))


def print_menu():
    print(_c("═" * 55, Fore.CYAN))
    print(_c("              PRINCIPAL MENU", Fore.CYAN + Style.BRIGHT))
    print(_c("═" * 55, Fore.CYAN))
    opts = [
        ("1", "Full scan (ARP + ports + analysis)"),
        ("2", "Quick scan (high probability only)"),
        ("3", "Show last result"),
        ("4", "Export report (JSON / CSV / TXT)"),
        ("5", "Show available network interfaces"),
        ("6", "EXIT"),
    ]
    for key, desc in opts:
        print(f"  {_c(key, Fore.YELLOW + Style.BRIGHT)}. {desc}")
    print(_c("═" * 55, Fore.CYAN))


def print_scan_summary(hosts: list, network: str):
    print(f"\n{_c('►', Fore.CYAN)} Rede: {_c(network, Fore.WHITE + Style.BRIGHT)}")
    print(f"{_c('►', Fore.CYAN)} Hosts found: {_c(str(len(hosts)), Fore.WHITE + Style.BRIGHT)}\n")


def print_progress(completed: int, total: int, label: str = ""):
    if total == 0:
        return
    pct    = int(completed / total * 100)
    filled = int(30 * completed / total)
    bar    = "█" * filled + "░" * (30 - filled)
    print(
        f"\r  {_c(bar, Fore.CYAN)} {pct:3d}% ({completed}/{total}) {label}    ",
        end="", flush=True,
    )
    if completed == total:
        print()


def print_device(device: dict, verbose: bool = False):
    level  = device.get("level", "NONE")
    color  = LEVEL_COLORS.get(level, "")
    label  = device.get("label", "")
    ip     = device["ip"]
    mac    = device.get("mac", "N/A")
    vendor = device.get("vendor", "Unknown")
    score  = device.get("score", 0)
    ports  = device.get("open_ports", [])
    evid   = device.get("evidence", [])
    onvif  = device.get("onvif_info")
    creds  = device.get("weak_creds")
    paths  = device.get("cam_paths", [])

    print(f"\n  {_c(label, color)}  {_c(ip, Fore.WHITE + Style.BRIGHT)}")
    print(f"    {'MAC:':<14} {_c(mac, Fore.WHITE)}")
    print(f"    {'Manufacturer:':<14} {_c(vendor, Fore.WHITE)}")
    print(f"    {'Score:':<14} {_c(str(score), color)}")

    if ports:
        ports_str = ", ".join(str(p) for p in ports)
        print(f"    {'ports:':<14} {_c(ports_str, Fore.CYAN)}")

    if onvif:
        print(f"    {'ONVIF:':<14} {_c(onvif, Fore.GREEN)}")

    if creds:
        print(f"    {'⚠ password:':<14} {_c(creds, Fore.RED + Style.BRIGHT)}")

    if paths:
        print(f"    {'paths:':<14} {_c(', '.join(paths[:3]), Fore.CYAN)}")

    if evid and (verbose or level in ("HIGH", "MEDIUM")):
        print(f"    {'Evidence:':<14}")
        for ev in evid[:5]:
            print(f"      {_c('•', Fore.YELLOW)} {ev}")


def print_results(results: List[Dict[str, Any]], verbose: bool = False):
    if not results:
        print(_c("  No results available.", Fore.YELLOW))
        return

    counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "NONE": 0, "ERROR": 0}
    for r in results:
        counts[r.get("level", "NONE")] = counts.get(r.get("level", "NONE"), 0) + 1

    print(f"\n{_c('═' * 70, Fore.CYAN)}")
    print(_c("  SCAN RESULTS", Fore.CYAN + Style.BRIGHT))
    print(_c("═" * 70, Fore.CYAN))
    print(f"  🔴 High probability:   {_c(str(counts['HIGH']),   Fore.RED    + Style.BRIGHT)}")
    print(f"  🟡 Medium probability:  {_c(str(counts['MEDIUM']), Fore.YELLOW + Style.BRIGHT)}")
    print(f"  🟢 Low probability:  {_c(str(counts['LOW']),    Fore.GREEN)}")
    print(f"  ⚪ No open ports:   {_c(str(counts['NONE']),   Fore.WHITE  + Style.DIM)}")
    print(_c("─" * 70, Fore.CYAN))

    order   = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "NONE": 3, "ERROR": 4}
    sorted_ = sorted(results, key=lambda x: (order.get(x.get("level"), 5), x["ip"]))

    for dev in sorted_:
        print_device(dev, verbose=verbose)

    # Vulnerability summary
    vuln = [r for r in results if r.get("weak_creds")]
    if vuln:
        print(_c(f"\n  ⚠  {len(vuln)} device(s) with default credentials enabled:", Fore.RED + Style.BRIGHT))
        for r in vuln:
            print(f"     {_c(r['ip'], Fore.WHITE + Style.BRIGHT)}  →  {_c(r['weak_creds'], Fore.RED)}")

    onvif_devs = [r for r in results if r.get("onvif_info")]
    if onvif_devs:
        print(_c(f"\n  📡 {len(onvif_devs)} device(s) with ONVIF confirmed(s):", Fore.GREEN + Style.BRIGHT))
        for r in onvif_devs:
            print(f"     {_c(r['ip'], Fore.WHITE + Style.BRIGHT)}  →  {r['onvif_info']}")

    print(_c("\n" + "═" * 70, Fore.CYAN))


def print_interfaces(interfaces: list):
    print(f"\n{_c('─' * 50, Fore.CYAN)}")
    print(_c("  AVAILABLE NETWORK INTERFACES", Fore.CYAN + Style.BRIGHT))
    print(_c("─" * 50, Fore.CYAN))
    if not interfaces:
        print(_c("  No interfaces detected.", Fore.YELLOW))
        return
    for iface in interfaces:
        print(f"  {_c(iface['name'], Fore.WHITE + Style.BRIGHT):<18} "
              f"{_c(iface['ip'], Fore.CYAN):<18}  "
              f"rede: {_c(iface['network'], Fore.GREEN)}")
    print(_c("─" * 50, Fore.CYAN))


# ─── Export ───────────────────────────────────────────────────────────────────

def export_json(results: List[Dict[str, Any]], filepath: str = None) -> str:
    if filepath is None:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        filepath = os.path.join(OUTPUT_DIR, f"camhunter_{ts}.json")
    with open(filepath, 'w', encoding='utf-8') as f:
        json.dump({
            "scan_date":     datetime.now().isoformat(),
            "total_devices": len(results),
            "results":       results,
        }, f, indent=2, ensure_ascii=False)
    return filepath


def export_csv(results: List[Dict[str, Any]], filepath: str = None) -> str:
    if filepath is None:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        filepath = os.path.join(OUTPUT_DIR, f"camhunter_{ts}.csv")
    fieldnames = ["ip", "mac", "vendor", "score", "level", "label",
                  "open_ports", "onvif_info", "weak_creds", "cam_paths", "evidence"]
    with open(filepath, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in results:
            writer.writerow({
                "ip":         r.get("ip", ""),
                "mac":        r.get("mac", ""),
                "vendor":     r.get("vendor", ""),
                "score":      r.get("score", 0),
                "level":      r.get("level", ""),
                "label":      r.get("label", ""),
                "open_ports": "|".join(str(p) for p in r.get("open_ports", [])),
                "onvif_info": r.get("onvif_info") or "",
                "weak_creds": r.get("weak_creds") or "",
                "cam_paths":  "|".join(r.get("cam_paths", [])),
                "evidence":   " | ".join(r.get("evidence", [])),
            })
    return filepath


def export_txt(results: List[Dict[str, Any]], filepath: str = None) -> str:
    """Human-readable text report."""
    if filepath is None:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        filepath = os.path.join(OUTPUT_DIR, f"camhunter_{ts}.txt")

    lines = [
        "=" * 70,
        f"  CamHunter Pro v{APP_VERSION} — Relatório de Varredura",
        f"  Data: {datetime.now().strftime('%d/%m/%Y %H:%M:%S')}",
        "=" * 70,
        "",
    ]

    counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for r in results:
        lvl = r.get("level", "NONE")
        if lvl in counts:
            counts[lvl] += 1

    lines += [
        f"  Dispositivos — Alta: {counts['HIGH']}  Média: {counts['MEDIUM']}  Baixa: {counts['LOW']}",
        "",
    ]

    for r in sorted(results, key=lambda x: -x.get("score", 0)):
        lines += [
            f"  {'─' * 60}",
            f"  IP:         {r.get('ip','')}",
            f"  MAC:        {r.get('mac','')}",
            f"  Fabricante: {r.get('vendor','')}",
            f"  Nível:      {r.get('label','')}   (score {r.get('score',0)})",
            f"  Portas:     {', '.join(str(p) for p in r.get('open_ports',[]))}",
        ]
        if r.get("onvif_info"):
            lines.append(f"  ONVIF:      {r['onvif_info']}")
        if r.get("weak_creds"):
            lines.append(f"  ⚠ Senha:   {r['weak_creds']}")
        if r.get("cam_paths"):
            lines.append(f"  Caminhos:   {', '.join(r['cam_paths'][:3])}")
        lines.append("  Evidências:")
        for ev in r.get("evidence", []):
            lines.append(f"    • {ev}")
        lines.append("")

    with open(filepath, 'w', encoding='utf-8') as f:
        f.write("\n".join(lines))
    return filepath


# ─── Misc ─────────────────────────────────────────────────────────────────────

def print_no_results_yet():
    print(_c("  ⚠ No scan has been performed yet. Run option 1 first.", Fore.YELLOW))


def print_export_success(filepath: str, fmt: str):
    print(_c(f"\n  ✔ {fmt} report saved: {filepath}", Fore.GREEN + Style.BRIGHT))


def print_goodbye():
    print(_c("\n  Closing CamHunter. See you later!\n", Fore.CYAN))
