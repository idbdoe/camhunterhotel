# network.py - Network discovery: ARP scan, WS-Discovery, interface detection

import socket
import subprocess
import platform
import ipaddress
from typing import List, Tuple, Optional

try:
    import netifaces
    HAS_NETIFACES = True
except ImportError:
    HAS_NETIFACES = False

try:
    from scapy.all import ARP, Ether, srp, conf
    conf.verb = 0
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False


# ─── Network Detection ────────────────────────────────────────────────────────

def get_local_network() -> Optional[str]:
    if HAS_NETIFACES:
        return _get_network_netifaces()
    return _get_network_socket()


def _get_network_netifaces() -> Optional[str]:
    for iface in netifaces.interfaces():
        addrs = netifaces.ifaddresses(iface)
        if netifaces.AF_INET in addrs:
            for addr in addrs[netifaces.AF_INET]:
                ip      = addr.get('addr', '')
                netmask = addr.get('netmask', '')
                if ip and netmask and not ip.startswith('127.'):
                    try:
                        network = ipaddress.IPv4Network(f"{ip}/{netmask}", strict=False)
                        if network.prefixlen <= 24:
                            return str(network)
                    except ValueError:
                        continue
    return None


def _get_network_socket() -> Optional[str]:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        parts = local_ip.split('.')
        return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    except Exception:
        return None


def get_local_ip() -> Optional[str]:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return None


def get_all_interfaces() -> List[dict]:
    """Return list of all active network interfaces with IP/mask."""
    interfaces = []
    if HAS_NETIFACES:
        for iface in netifaces.interfaces():
            addrs = netifaces.ifaddresses(iface)
            if netifaces.AF_INET in addrs:
                for addr in addrs[netifaces.AF_INET]:
                    ip  = addr.get('addr', '')
                    mask = addr.get('netmask', '')
                    if ip and not ip.startswith('127.'):
                        try:
                            net = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
                            interfaces.append({
                                "name":    iface,
                                "ip":      ip,
                                "netmask": mask,
                                "network": str(net),
                            })
                        except ValueError:
                            pass
    return interfaces


# ─── ARP Scan ─────────────────────────────────────────────────────────────────

def arp_scan(network_cidr: str) -> List[Tuple[str, str]]:
    if HAS_SCAPY:
        return _arp_scan_scapy(network_cidr)
    return _arp_scan_ping(network_cidr)


def _arp_scan_scapy(network_cidr: str) -> List[Tuple[str, str]]:
    from config import ARP_TIMEOUT
    try:
        pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=network_cidr)
        answered, _ = srp(pkt, timeout=ARP_TIMEOUT, verbose=False)
        hosts = [(rcv.psrc, rcv.hwsrc.upper()) for _, rcv in answered]
        return hosts
    except Exception as e:
        print(f"  [ARP error: {e}] Usando fallback ping scan...")
        return _arp_scan_ping(network_cidr)


def _arp_scan_ping(network_cidr: str) -> List[Tuple[str, str]]:
    import concurrent.futures
    network = ipaddress.IPv4Network(network_cidr, strict=False)
    hosts   = []

    def ping(ip_str: str) -> Optional[Tuple[str, str]]:
        try:
            cmd = (["ping", "-n", "1", "-w", "500", ip_str]
                   if platform.system().lower() == "windows"
                   else ["ping", "-c", "1", "-W", "1", ip_str])
            res = subprocess.run(cmd, capture_output=True, timeout=3)
            if res.returncode == 0:
                mac = get_mac_from_arp_table(ip_str)
                return (ip_str, mac or "00:00:00:00:00:00")
        except Exception:
            pass
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as ex:
        futures = {ex.submit(ping, str(ip)): ip for ip in network.hosts()}
        for f in concurrent.futures.as_completed(futures):
            r = f.result()
            if r:
                hosts.append(r)

    return sorted(hosts, key=lambda x: ipaddress.IPv4Address(x[0]))


def get_mac_from_arp_table(ip: str) -> Optional[str]:
    try:
        if platform.system().lower() == "windows":
            res = subprocess.run(["arp", "-a", ip], capture_output=True, text=True, timeout=3)
            for line in res.stdout.split('\n'):
                if ip in line:
                    for part in line.split():
                        if '-' in part and len(part) == 17:
                            return part.replace('-', ':').upper()
        else:
            res = subprocess.run(["arp", "-n", ip], capture_output=True, text=True, timeout=3)
            for line in res.stdout.split('\n'):
                if ip in line:
                    for part in line.split():
                        if ':' in part and len(part) == 17:
                            return part.upper()
    except Exception:
        pass
    return None


def get_hostname(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""
