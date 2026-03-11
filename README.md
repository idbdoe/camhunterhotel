# CamHunter

CamHunter is a CLI utility for discovering potential IP cameras on a local network using ARP discovery, port scanning, and service fingerprinting.

> ⚠️ **Legal and ethical use only**: Run this tool only on networks you own or where you have explicit written authorization.

## Features

- Automatic local network detection (with manual CIDR fallback)
- Host discovery via ARP (Scapy) with ping fallback
- Multi-host camera-focused port scanning
- Heuristic analysis with:
  - RTSP probing
  - ONVIF checks (UDP + HTTP)
  - HTTP keyword and path probing
  - MAC OUI vendor correlation
- Colorized terminal report and export to JSON/CSV/TXT

## Requirements

- Python 3.10+
- Dependencies listed in `requirements.txt`

## Installation

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
python main.py
```

Then choose one of the interactive menu options:

1. Full scan
2. Quick scan
3. Show previous results
4. Export report
5. Show interfaces
6. Exit

## Notes

- Some environments require elevated privileges for ARP scanning.
- Detection is heuristic-based and may produce false positives/negatives.
- Prefer running scans during low-traffic windows in production networks.
