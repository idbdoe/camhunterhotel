# scanner.py - Port scanning with banner grabbing

import socket
import concurrent.futures
from typing import List, Dict, Any, Optional

from config import CAMERA_PORTS, PORT_TIMEOUT, MAX_THREADS


def scan_host(ip: str, ports: List[int] = None) -> Dict[str, Any]:
    if ports is None:
        ports = CAMERA_PORTS

    open_ports = []

    def check_port(port: int) -> bool:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(PORT_TIMEOUT)
            result = sock.connect_ex((ip, port))
            sock.close()
            return result == 0
        except Exception:
            return False

    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
        futures = {ex.submit(check_port, port): port for port in ports}
        for f in concurrent.futures.as_completed(futures):
            if f.result():
                open_ports.append(futures[f])

    return {"ip": ip, "open_ports": sorted(open_ports)}


def grab_banner(ip: str, port: int, timeout: float = 2.0) -> str:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))
        sock.send(b"HEAD / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\n\r\n")
        banner = sock.recv(1024).decode('utf-8', errors='ignore')
        sock.close()
        return banner
    except Exception:
        return ""


def scan_multiple_hosts(
    hosts: List[tuple],
    ports: List[int] = None,
    progress_callback=None,
) -> List[Dict[str, Any]]:
    if ports is None:
        ports = CAMERA_PORTS

    results   = []
    total     = len(hosts)
    completed = 0

    def scan_with_meta(ip_mac):
        ip, mac  = ip_mac
        result   = scan_host(ip, ports)
        result["mac"] = mac
        return result

    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_THREADS) as ex:
        futures = {ex.submit(scan_with_meta, h): h for h in hosts}
        for f in concurrent.futures.as_completed(futures):
            completed += 1
            try:
                results.append(f.result())
            except Exception as e:
                ip = futures[f][0]
                results.append({
                    "ip": ip, "mac": "00:00:00:00:00:00",
                    "open_ports": [], "error": str(e),
                })
            if progress_callback:
                progress_callback(completed, total)

    return sorted(results, key=lambda x: socket.inet_aton(x["ip"]))
