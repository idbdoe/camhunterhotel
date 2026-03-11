#!/usr/bin/env python3
# main.py - CamHunter Pro: Hidden IP Camera Discovery Tool
# Use ONLY on networks you own or have explicit written permission to scan.

import sys
import os
import time
import ipaddress

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import reporter
from network import get_local_network, arp_scan, get_all_interfaces
from scanner import scan_multiple_hosts
from analyzer import analyze_all


last_results = None
last_network = None


# ─── Scan Engine ──────────────────────────────────────────────────────────────

def discover_and_scan(network: str) -> list:
    """ARP discovery + port scan. Returns raw scan results."""
    global last_network
    last_network = network

    print(reporter._c(f"\n  [2/4] ARP scan in rede {network}...", reporter.Fore.CYAN))
    t0    = time.time()
    hosts = arp_scan(network)

    if not hosts:
        print(reporter._c("  ✗ No hosts found.", reporter.Fore.YELLOW))
        return []

    reporter.print_scan_summary(hosts, network)
    print(reporter._c(f"  ✔ Completed in {time.time()-t0:.1f}s", reporter.Fore.GREEN))

    print(reporter._c(f"\n  [3/4] Port scanning on {len(hosts)} host(s)...", reporter.Fore.CYAN))

    def port_prog(d, t):
        reporter.print_progress(d, t, "hosts")

    t1           = time.time()
    scan_results = scan_multiple_hosts(hosts, progress_callback=port_prog)
    print(reporter._c(f"  ✔ Completed in {time.time()-t1:.1f}s", reporter.Fore.GREEN))
    return scan_results


def run_analysis(scan_results: list, quick: bool = False) -> list:
    """Fingerprint and analyze scan results."""
    global last_results

    if quick:
        # Only analyze hosts with open ports
        scan_results = [r for r in scan_results if r.get("open_ports")]

    print(reporter._c(f"\n  [4/4] Analyzing... {len(scan_results)} devices...", reporter.Fore.CYAN))

    def ana_prog(d, t):
        reporter.print_progress(d, t, "analyzed")

    t2       = time.time()
    analyzed = analyze_all(scan_results, progress_callback=ana_prog)
    print(reporter._c(f"  ✔ completed in {time.time()-t2:.1f}s", reporter.Fore.GREEN))

    last_results = analyzed
    return analyzed


# ─── Menu Actions ─────────────────────────────────────────────────────────────

def resolve_network() -> str | None:
    """Auto-detect or ask for network CIDR."""
    print(reporter._c("\n  [1/4] Detecting local network...", reporter.Fore.CYAN))
    network = get_local_network()
    if not network:
        print(reporter._c("  ✗ Automatic detection failed..", reporter.Fore.YELLOW))
        interfaces = get_all_interfaces()
        if interfaces:
            reporter.print_interfaces(interfaces)
        network = input(reporter._c(
            "  Enter the network manually (e.g., 192.168.1.0/24): ",
            reporter.Fore.YELLOW,
        )).strip()
        if not network:
            return None
        try:
            network = str(ipaddress.ip_network(network, strict=False))
        except ValueError:
            print(reporter._c("  ✗ Invalid CIDR format.", reporter.Fore.RED))
            return None
    else:
        print(reporter._c(f"  ✔ network: {network}", reporter.Fore.GREEN))
    return network


def action_full_scan():
    global last_results
    network = resolve_network()
    if not network:
        return
    scan_results = discover_and_scan(network)
    if not scan_results:
        return
    analyzed = run_analysis(scan_results, quick=False)
    reporter.print_results(analyzed)
    cam_count = sum(1 for r in analyzed if r.get("level") in ("HIGH", "MEDIUM"))
    if cam_count:
        print(reporter._c(
            f"\n  💡 {cam_count} Probable camera(s). Use option 4 to export.",
            reporter.Fore.YELLOW,
        ))


def action_quick_scan():
    """Quick scan: skip devices with no open ports in analysis."""
    global last_results
    network = resolve_network()
    if not network:
        return
    scan_results = discover_and_scan(network)
    if not scan_results:
        return
    analyzed = run_analysis(scan_results, quick=True)
    # Show only HIGH and MEDIUM
    filtered = [r for r in analyzed if r.get("level") in ("HIGH", "MEDIUM")]
    if filtered:
        reporter.print_results(filtered)
        print(reporter._c(
            f"  (Showing only high/medium probability. Total analyzed: {len(analyzed)})",
            reporter.Fore.CYAN,
        ))
    else:
        print(reporter._c("\n  ✔ No high/medium probability cameras found.", reporter.Fore.GREEN))
    last_results = analyzed


def action_show_results():
    if not last_results:
        reporter.print_no_results_yet()
        return
    choice = input(reporter._c(
        "  Modo verbose? (s/N): ", reporter.Fore.YELLOW,
    )).strip().lower()
    reporter.print_results(last_results, verbose=(choice == 's'))


def action_export():
    if not last_results:
        reporter.print_no_results_yet()
        return
    print(reporter._c("\n  Formato:", reporter.Fore.CYAN))
    print("    1. JSON")
    print("    2. CSV")
    print("    3. TXT (relatório legível)")
    print("    4. Todos (JSON + CSV + TXT)")
    choice = input(reporter._c("  Escolha: ", reporter.Fore.YELLOW)).strip()

    if choice in ("1", "4"):
        path = reporter.export_json(last_results)
        reporter.print_export_success(path, "JSON")
    if choice in ("2", "4"):
        path = reporter.export_csv(last_results)
        reporter.print_export_success(path, "CSV")
    if choice in ("3", "4"):
        path = reporter.export_txt(last_results)
        reporter.print_export_success(path, "TXT")
    if choice not in ("1", "2", "3", "4"):
        print(reporter._c("  Opção inválida.", reporter.Fore.RED))


def action_show_interfaces():
    interfaces = get_all_interfaces()
    reporter.print_interfaces(interfaces)


# ─── Main Loop ────────────────────────────────────────────────────────────────

def main():
    reporter.print_banner()
    print(reporter._c(
        "  ⚠  LEGAL NOTICE: This tool performs active network scanning.\n"
        "     Use only on networks you own or have explicit permission to test.\n"
        "     Unauthorized scans may be illegal. Hidden cameras too .\n",
        reporter.Fore.YELLOW,
    ))

    actions = {
        "1": action_full_scan,
        "2": action_quick_scan,
        "3": action_show_results,
        "4": action_export,
        "5": action_show_interfaces,
    }

    while True:
        reporter.print_menu()
        try:
            choice = input(reporter._c("  Your option: ", reporter.Fore.YELLOW)).strip()
        except (KeyboardInterrupt, EOFError):
            print()
            reporter.print_goodbye()
            sys.exit(0)

        if choice == "6":
            reporter.print_goodbye()
            sys.exit(0)

        action = actions.get(choice)
        if action:
            try:
                action()
            except PermissionError:
                print(reporter._c(
                    "\n  ✗ Permission denied. ARP scan requires root/administrator privileges.\n"
                    "    Execute: sudo python3 main.py",
                    reporter.Fore.RED,
                ))
            except KeyboardInterrupt:
                print(reporter._c("\n\n  Scan interrupted by the user.", reporter.Fore.YELLOW))
        else:
            print(reporter._c("  ✗ Invalid option. Choose between 1–6.", reporter.Fore.RED))

        print()
        input(reporter._c("  Press enter to continue...", reporter.Fore.CYAN))
        print("\n" * 2)


if __name__ == "__main__":
    main()
