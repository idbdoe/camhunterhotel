# analyzer.py - Device fingerprinting, RTSP/HTTP/ONVIF probing, auth check

import socket
import ssl
import re
from typing import Dict, Any, Optional, Tuple, List

try:
    import requests
    requests.packages.urllib3.disable_warnings()
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

from config import (
    CAMERA_KEYWORDS, CAMERA_VENDORS, CAMERA_PROBE_PATHS,
    RTSP_PORTS, HTTP_PORTS, ONVIF_PORTS,
    HTTP_TIMEOUT, RTSP_TIMEOUT, AUTH_TIMEOUT,
    SCORE_RTSP_CONFIRMED, SCORE_RTSP_PORT_OPEN,
    SCORE_HTTP_KEYWORDS, SCORE_KNOWN_VENDOR, SCORE_HTTP_PORT_OPEN,
    SCORE_ONVIF_CONFIRMED, SCORE_CAMERA_PATH, SCORE_WEAK_AUTH,
    THRESHOLD_HIGH, THRESHOLD_MEDIUM,
    DEFAULT_CREDENTIALS,
)


# Cache lookups used in hot paths.
_VENDOR_BY_PREFIX = {
    prefix.upper(): vendor
    for vendor, prefixes in CAMERA_VENDORS.items()
    for prefix in prefixes
}
_CAMERA_KEYWORDS_LOWER = tuple(kw.lower() for kw in CAMERA_KEYWORDS)


# ─── Vendor / MAC ─────────────────────────────────────────────────────────────

def identify_vendor(mac: str) -> Optional[str]:
    """Identify manufacturer from MAC OUI prefix."""
    if not mac or mac == "00:00:00:00:00:00":
        return None
    prefix3 = mac.upper()[:8]
    return _VENDOR_BY_PREFIX.get(prefix3)


# ─── RTSP ─────────────────────────────────────────────────────────────────────

def check_rtsp(ip: str, port: int) -> Tuple[bool, str]:
    """Send RTSP OPTIONS and check response."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(RTSP_TIMEOUT)
        sock.connect((ip, port))
        req = (
            f"OPTIONS rtsp://{ip}:{port}/ RTSP/1.0\r\n"
            f"CSeq: 1\r\nUser-Agent: VLC/3.0\r\n\r\n"
        ).encode()
        sock.send(req)
        resp = sock.recv(512).decode('utf-8', errors='ignore')
        sock.close()
        if 'RTSP/1.0' in resp or 'RTSP/2.0' in resp:
            return True, resp[:120]
        return False, resp[:80]
    except Exception:
        return False, ""


# ─── ONVIF ────────────────────────────────────────────────────────────────────

ONVIF_WS_DISCOVERY = b"""<?xml version="1.0" encoding="UTF-8"?>
<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope"
            xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing"
            xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"
            xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
  <e:Header>
    <w:MessageID>uuid:probe-1</w:MessageID>
    <w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>
    <w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>
  </e:Header>
  <e:Body>
    <d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe>
  </e:Body>
</e:Envelope>"""

ONVIF_GET_DEVICE_INFO = """<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Body>
    <tds:GetDeviceInformation xmlns:tds="http://www.onvif.org/ver10/device/wsdl"/>
  </s:Body>
</s:Envelope>"""


def check_onvif_udp(ip: str, timeout: float = 2.0) -> Tuple[bool, str]:
    """WS-Discovery probe via UDP multicast."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(ONVIF_WS_DISCOVERY, ("239.255.255.250", 3702))
        # also unicast
        sock.sendto(ONVIF_WS_DISCOVERY, (ip, 3702))
        try:
            data, addr = sock.recvfrom(4096)
            text = data.decode('utf-8', errors='ignore')
            sock.close()
            if "onvif" in text.lower() or "NetworkVideoTransmitter" in text:
                return True, text[:200]
        except socket.timeout:
            pass
        sock.close()
    except Exception:
        pass
    return False, ""


def check_onvif_http(ip: str, port: int) -> Tuple[bool, str]:
    """POST to common ONVIF device service path."""
    if not HAS_REQUESTS:
        return False, ""
    urls = [
        f"http://{ip}:{port}/onvif/device_service",
        f"http://{ip}:{port}/onvif/Device",
    ]
    for url in urls:
        try:
            resp = requests.post(
                url,
                data=ONVIF_GET_DEVICE_INFO,
                headers={"Content-Type": "application/soap+xml"},
                timeout=HTTP_TIMEOUT,
                verify=False,
            )
            body = resp.text.lower()
            if "onvif" in body or "manufacturer" in body or "model" in body:
                # Extract model info
                mfr = re.search(r'<[^>]*manufacturer[^>]*>([^<]+)', resp.text, re.I)
                model = re.search(r'<[^>]*model[^>]*>([^<]+)', resp.text, re.I)
                info = ""
                if mfr:
                    info += f"Mfr:{mfr.group(1).strip()} "
                if model:
                    info += f"Model:{model.group(1).strip()}"
                return True, info.strip() or "ONVIF device"
        except Exception:
            pass
    return False, ""


# ─── HTTP ─────────────────────────────────────────────────────────────────────

def check_http(ip: str, port: int) -> Tuple[bool, str, str]:
    """HTTP/HTTPS probe for camera keywords."""
    scheme = "https" if port in [443, 8443] else "http"
    url = f"{scheme}://{ip}:{port}/"
    if HAS_REQUESTS:
        return _check_http_requests(url, port)
    return _check_http_socket(ip, port, scheme)


def _check_http_requests(url: str, port: int) -> Tuple[bool, str, str]:
    try:
        resp = requests.get(
            url, timeout=HTTP_TIMEOUT, verify=False,
            allow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0"}
        )
        server = resp.headers.get('Server', '')
        content = resp.text[:3000].lower()
        all_headers = str(resp.headers).lower()
        found = [kw for kw in _CAMERA_KEYWORDS_LOWER
                 if kw in content or kw in all_headers]
        snippet = f"HTTP {resp.status_code} | Server:{server}"
        if found:
            snippet += f" | KW:{','.join(found[:3])}"
        return bool(found), server, snippet
    except Exception:
        return False, "", ""


def _check_http_socket(ip: str, port: int, scheme: str) -> Tuple[bool, str, str]:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(HTTP_TIMEOUT)
        sock.connect((ip, port))
        if scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=ip)
        req = (
            f"GET / HTTP/1.1\r\nHost: {ip}:{port}\r\n"
            f"User-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
        ).encode()
        sock.send(req)
        buf = b""
        while len(buf) < 4096:
            chunk = sock.recv(1024)
            if not chunk:
                break
            buf += chunk
        sock.close()
        text = buf.decode('utf-8', errors='ignore').lower()
        server = ""
        for line in text.split('\n'):
            if line.lower().startswith('server:'):
                server = line.split(':', 1)[1].strip()
                break
        found = [kw for kw in _CAMERA_KEYWORDS_LOWER if kw in text]
        snippet = f"Server:{server}" + (f" | KW:{','.join(found[:3])}" if found else "")
        return bool(found), server, snippet
    except Exception:
        return False, "", ""


def probe_camera_paths(ip: str, port: int) -> List[str]:
    """Try known camera paths and return accessible ones."""
    if not HAS_REQUESTS:
        return []
    scheme = "https" if port in [443, 8443] else "http"
    found_paths = []
    with requests.Session() as session:
        for path in CAMERA_PROBE_PATHS[1:]:   # skip '/' already checked
            url = f"{scheme}://{ip}:{port}{path}"
            try:
                resp = session.get(
                    url, timeout=2.0, verify=False,
                    allow_redirects=False,
                    headers={"User-Agent": "Mozilla/5.0"},
                )
                # 200, 301, 302, 401 all indicate something is there
                if resp.status_code in (200, 301, 302, 401, 403):
                    found_paths.append(f"{path} [{resp.status_code}]")
                    if len(found_paths) >= 4:
                        break
            except Exception:
                pass
    return found_paths


def check_default_credentials(ip: str, port: int) -> Tuple[bool, str]:
    """Try a small set of default credentials via HTTP Basic Auth."""
    if not HAS_REQUESTS:
        return False, ""
    scheme = "https" if port in [443, 8443] else "http"
    with requests.Session() as session:
        for user, pwd in DEFAULT_CREDENTIALS[:8]:   # limit for speed
            try:
                resp = session.get(
                    f"{scheme}://{ip}:{port}/",
                    auth=(user, pwd),
                    timeout=AUTH_TIMEOUT,
                    verify=False,
                )
                if resp.status_code == 200 and resp.status_code != 401:
                    return True, f"{user}:{pwd}"
            except Exception:
                pass
    return False, ""


# ─── Main Analysis ────────────────────────────────────────────────────────────

def analyze_device(scan_result: Dict[str, Any]) -> Dict[str, Any]:
    """Full analysis pipeline for a single host."""
    ip         = scan_result["ip"]
    mac        = scan_result.get("mac", "")
    open_ports = scan_result.get("open_ports", [])
    open_ports_set = set(open_ports)

    score        = 0
    evidence     = []
    rtsp_details = {}
    http_details = {}
    onvif_info   = None
    weak_creds   = None
    cam_paths    = []

    # 1. Vendor
    vendor = identify_vendor(mac)
    if vendor:
        score += SCORE_KNOWN_VENDOR
        evidence.append(f"Fabricante conhecido: {vendor}")

    # 2. ONVIF UDP discovery
    onvif_udp, onvif_resp = check_onvif_udp(ip)
    if onvif_udp:
        score += SCORE_ONVIF_CONFIRMED
        onvif_info = onvif_resp
        evidence.append("ONVIF WS-Discovery: resposta positiva")

    # 3. RTSP
    for port in RTSP_PORTS:
        if port in open_ports_set:
            is_rtsp, resp = check_rtsp(ip, port)
            if is_rtsp:
                score += SCORE_RTSP_CONFIRMED
                evidence.append(f"RTSP confirmado na porta {port}")
                rtsp_details[port] = resp
            else:
                score += SCORE_RTSP_PORT_OPEN
                evidence.append(f"Porta RTSP {port} aberta (não confirmado)")
                rtsp_details[port] = "porta aberta"

    # 4. ONVIF HTTP
    for port in ONVIF_PORTS:
        if port in open_ports_set:
            onvif_http, onvif_info_http = check_onvif_http(ip, port)
            if onvif_http:
                score += SCORE_ONVIF_CONFIRMED
                onvif_info = onvif_info_http
                evidence.append(f"ONVIF HTTP confirmado (porta {port}): {onvif_info_http}")
                break

    # 5. HTTP
    for port in HTTP_PORTS:
        if port in open_ports_set:
            has_kw, server, snippet = check_http(ip, port)
            if has_kw:
                score += SCORE_HTTP_KEYWORDS
                evidence.append(f"Keywords HTTP (porta {port}): {snippet}")
                http_details[port] = snippet

                # Probe extra paths
                paths = probe_camera_paths(ip, port)
                if paths:
                    score += SCORE_CAMERA_PATH
                    cam_paths.extend(paths)
                    evidence.append(f"Caminhos de câmera acessíveis: {', '.join(paths[:3])}")

                # Check default creds only if looks like camera
                if score >= THRESHOLD_MEDIUM:
                    vuln, cred = check_default_credentials(ip, port)
                    if vuln:
                        score += SCORE_WEAK_AUTH
                        weak_creds = cred
                        evidence.append(f"⚠ Credencial padrão ativa: {cred}")
            else:
                score += SCORE_HTTP_PORT_OPEN
                if snippet:
                    http_details[port] = snippet

    # 6. Classification
    if score >= THRESHOLD_HIGH:
        level = "HIGH";   label = "🔴 High probability"
    elif score >= THRESHOLD_MEDIUM:
        level = "MEDIUM"; label = "🟡 Medium probability"
    elif open_ports:
        level = "LOW";    label = "🟢 Low probability"
    else:
        level = "NONE";   label = "⚪ No open ports"

    return {
        "ip":           ip,
        "mac":          mac,
        "vendor":       vendor or "Unknown",
        "open_ports":   open_ports,
        "score":        score,
        "level":        level,
        "label":        label,
        "evidence":     evidence,
        "rtsp_details": rtsp_details,
        "http_details": http_details,
        "onvif_info":   onvif_info,
        "weak_creds":   weak_creds,
        "cam_paths":    cam_paths,
    }


def analyze_all(scan_results: list, progress_callback=None) -> list:
    import concurrent.futures
    from config import ANALYZE_THREADS
    analyzed  = []
    total     = len(scan_results)
    completed = 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=ANALYZE_THREADS) as executor:
        futures = {executor.submit(analyze_device, r): r for r in scan_results}
        for future in concurrent.futures.as_completed(futures):
            completed += 1
            try:
                result = future.result()
                analyzed.append(result)
            except Exception as e:
                raw = futures[future]
                analyzed.append({
                    **raw, "score": 0, "level": "ERROR",
                    "label": "❌ Erro na análise", "evidence": [str(e)],
                    "vendor": "Erro", "onvif_info": None, "weak_creds": None,
                    "cam_paths": [],
                })
            if progress_callback:
                progress_callback(completed, total)

    return sorted(analyzed, key=lambda x: (-x["score"], x["ip"]))
