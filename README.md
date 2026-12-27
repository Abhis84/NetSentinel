# NetSentinel — AI-Powered Defensive Network Intrusion Detection System

NetSentinel is a runnable, defensive NIDS designed for local network monitoring, offline `.pcap` / `.pcapng` analysis, and lab/demo evaluation. It combines fast deterministic **rule heuristics** with a **Random Forest classifier** and an **unsupervised Isolation Forest anomaly detector**, persisted in SQLite (WAL mode) and streamed live to a dark SOC React + TypeScript dashboard.

> **Safety Boundary**: NetSentinel performs strictly passive capture on user-selected local interfaces, offline analysis of uploaded PCAP files, or replay of locally generated RFC1918/documentation synthetic PCAPs. It contains no offensive exploit payloads or active scanning code.

---

## Architecture

- **Capture Layer**: Live passive capture (TShark/Scapy), `.pcap`/`.pcapng` upload analyzer, and async **Replay/Demo Mode** (`1x`/`5x`/`10x`) requiring zero admin/root privileges.
- **Processing & Feature Engineering**: Time-windowed (5s) bidirectional flow aggregation with 32 shared features (`ml/feature_spec.py` → `ml/artifacts/feature_columns.json`), including packet/byte rates, IAT statistics, TCP flag ratios, vertical/horizontal fan-out, source-IP entropy, DNS query length, subdomain Shannon entropy, NXDOMAIN ratio, and TXT/NULL/ANY ratio.
- **Hybrid Detection Engine**:
  - Configurable rule detectors: **Port Scan** (vertical, horizontal, stealth SYN), **TCP SYN Flood**, **DoS Spikes** (PPS/BPS baseline + ICMP/UDP floods), **DNS Anomalies** (DGA entropy, tunneling length, unusual record types, NXDOMAIN bursts).
  - **Random Forest** (`Normal`, `PortScan`, `SYNFlood`, `DoS`, `DNSAnomaly`) + **Isolation Forest** (normalized `0.0–1.0` anomaly score).
  - Unified alert fusion with severity (`Low`, `Medium`, `High`, `Critical`) and human-readable **"Why this was flagged"** explanations.
- **Storage & Streaming**: SQLite WAL mode (7 tables: `capture_sessions`, `packets`, `flows`, `alerts`, `suspicious_ips`, `model_runs`, `export_logs`) + `WS /ws/live`.
- **Frontend**: React + TypeScript + Vite + Tailwind CSS v4 + Recharts + Lucide React (8 views: Overview, Live Monitor, **Deep Inspector (Wireshark Pro)**, Alerts & Triage, Suspicious IPs, PCAP Lab & Replay, ML Insights, Reports).
- **Wireshark Parity via TShark (3,000+ Dissectors)**: Real live captures record a `.pcapng` ring file via `dumpcap` alongside streaming `tshark -l -n` packets, powering full **Display Filters (`-Y`)**, **3-pane Packet Details Tree (`-V`) & Hex/ASCII Byte Dump (`-x`)**, **Follow TCP/UDP Stream (ASCII/Hex)**, **Expert Info**, **Conversations & Endpoints**, **Protocol Hierarchy Statistics**, **HTTP/TLS SNI/DNS Object Extraction**, **Packet Coloring Rules**, **Bookmarks/Comments**, and raw **`.pcapng` download**.
- **Reporting**: CSV, JSON, and styled ReportLab PDF incident reports (with printable HTML fallback).

---

## Platform Setup

### Linux (Debian / Ubuntu / Kali)
```bash
# Install TShark & libpcap (optional for Replay/Upload mode; required for live capture)
sudo apt update && sudo apt install -y tshark libpcap-dev python3-venv nodejs npm

# Allow non-root live packet capture via dumpcap (log out/in after adding group)
sudo usermod -aG wireshark "$USER"
# Alternatively inspect capabilities:
getcap /usr/bin/dumpcap
```

### macOS
```bash
brew install wireshark python@3.12 node
# Install ChmodBPF via Wireshark DMG/cask if you want non-root live capture
brew install --cask wireshark-chmodbpf
```

### Windows (10 / 11)
1. Install **Wireshark** (check **Install Npcap** during setup; optionally check *"Install Npcap in WinPcap API-compatible Mode"*).
2. Add Wireshark's install folder (usually `C:\Program Files\Wireshark`) to your system `PATH` so `tshark` is reachable.
3. Install **Python 3.12+** and **Node.js 20+**.
4. Create venv and install deps:
   ```powershell
   python -m venv .venv
   .venv\Scripts\activate
   pip install -r requirements.txt
   ```

---

## Quick Start (Zero Privileges Needed)

### 1. Backend Setup
```bash
cp .env.example .env
python3.13 -m venv .venv          # or python3.12 / python3
.venv/bin/pip install -r requirements.txt

# Generate 6 synthetic sample PCAPs & train bootstrap ML models
.venv/bin/python scripts/generate_sample_pcaps.py
PYTHONPATH=. .venv/bin/python ml/train.py

# Start FastAPI server (auto-initializes SQLite & auto-trains if artifacts missing)
.venv/bin/uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```
API docs are available at `http://127.0.0.1:8000/docs`.

### 2. Frontend Setup
```bash
cd frontend
npm install
npm run dev
```
Open **`http://localhost:5173`**.

*(You can also use `./scripts/run_backend.sh` and `./scripts/run_frontend.sh`.)*

---

## Demo Walkthrough

1. Open **Overview** (`http://localhost:5173`) and click **Replay Demo** (or go to **PCAP Lab & Replay** and replay `mixed_attack_lab.pcap` at `5x`).
2. Watch the WebSocket badge (**LIVE**), traffic/alert timeline chart, protocol donut, and toast notifications populate in real time.
3. Open **Live Monitor** to filter streaming packets by protocol, IP, port, or flagged status; pause/resume the feed; click any packet to open the detail drawer.
4. Open **Alerts & Triage** to filter `PortScan`, `SYNFlood`, `DoS`, and `DNSAnomaly` alerts, inspect **"Why this was flagged"** evidence and linked flow features, update status (`Investigating` / `Resolved` / `False Positive`), and save analyst notes.
5. Open **Suspicious IPs** to review 0–100 risk scores, top talkers, targeted ports, and apply `Watchlist` / `Allowlist` tags.
6. Open **ML Insights** to inspect the Random Forest metrics, confusion matrix, feature importances, model history, and note the honest **Synthetic Bootstrap Model** warning badge. You can optionally import a **CIC-IDS2017** or **UNSW-NB15** CSV file to retrain on real benchmark data.
7. Open **Reports** to export filtered **PDF**, **CSV**, or **JSON** incident reports and download past exports from history.

---

## Testing & Verification

```bash
# Run backend unit & integration tests
PYTHONPATH=. .venv/bin/pytest -q

# Typecheck and build frontend
cd frontend
npx tsc --noEmit
npm run build
```

---

## Troubleshooting

- **`tshark: Couldn't run dumpcap: Operation not permitted`**: Your user/container lacks packet capture privileges. NetSentinel automatically falls back cleanly so **PCAP Upload** and **Replay/Demo Mode** work identically without root. On a local Linux host, add your user to the `wireshark` group and re-login.
- **ML Synthetic Bootstrap Badge**: Out of the box, NetSentinel trains on synthetic bootstrap features so startup works offline. Do **not** cite synthetic accuracy/F1 as real-world detection benchmarks—import CIC-IDS2017 or UNSW-NB15 CSV data in **ML Insights** for realistic evaluation.
- **Port already in use**: Override `NETSENTINEL_PORT` in `.env` or pass `--port` to Uvicorn and update `frontend/vite.config.ts` proxy target.
- **PDF export fallback**: If ReportLab encounters an environment font/rendering issue, NetSentinel automatically generates a printable HTML fallback report and logs it in `export_logs`.
