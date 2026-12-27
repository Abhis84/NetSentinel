# NetSentinel — AI-Powered Defensive Network Intrusion Detection System

NetSentinel is a runnable, defensive NIDS designed for real-time local network monitoring, offline `.pcap` / `.pcapng` / `.pcapng.zst` forensic analysis, and lab/demo evaluation. It combines fast deterministic **rule & NDR heuristics**, a **Random Forest classifier** and **Isolation Forest anomaly detector** (accelerated with ONNX Runtime), persistent **`sharkd` Wireshark dissection**, **DuckDB columnar indexing**, and a **SQLite WAL** relational store—streamed to a dark SOC React + TypeScript dashboard.

> **Safety Boundary**: NetSentinel performs strictly passive capture on user-selected local interfaces, offline non-destructive analysis of uploaded PCAP files, or replay of locally generated synthetic PCAPs. It contains no offensive exploit payloads or active scanning code. TLS/QUIC decryption via `SSLKEYLOGFILE` is strictly **optional and per-session** (disabled / metadata-only by default).

---

## Key Capabilities & Architecture

### 1. Capture, Storage & Performance
- **Live Capture (`dumpcap` + `tshark`)**: Multi-interface capture with kernel BPF filters (`-f`), rotating ring buffers (`-b filesize:100000 -b files:10`), Zstandard compression of completed segments (`.pcapng.zst`), Extcap interface discovery (`sshdump`, `usbpcap`, `btmon`, `ciscodump`), and passive local PID attribution (`ss -tunp`).
- **Decoupled Dual Storage**:
  - **DuckDB (`data/duckdb/netsentinel.duckdb`)**: High-speed columnar index for packet headers and 5-second bidirectional flow summaries (100k+ frames filtered in `< 50 ms`).
  - **SQLite WAL (`data/netsentinel.db`)**: Low-volume relational state (`capture_sessions`, `alerts`, `suspicious_ips`, `model_runs`, `export_logs`, `pcap_analyses`, `packet_bookmarks`, `decryption_keys`, `network_assets`, `ml_feedback_samples`, etc.) with periodic `PRAGMA wal_checkpoint(TRUNCATE);`.
- **Storage Hygiene & Optional LAN Auth**: Configurable `MAX_CAPTURE_STORAGE_MB` and `RETENTION_DAYS` auto-pruning plus optional `API_TOKEN` middleware protecting mutating endpoints.

### 2. Persistent `sharkd` Engine & Wireshark Parity
- **Managed `sharkd` JSON-RPC 2.0 Daemon**: Keeps an LRU pool (max 4 sessions) over a local Unix socket (`WIRESHARK_PLUGIN_DIR=data/plugins` for custom Lua dissectors), delivering low-latency `load`, `frames`, `frame` (byte-offset tree-to-hex sync), `check` (live display filter validation), `complete` (field autocomplete), and `setcomment`.
- **Wireshark Toolkit & Utilities**: Wraps all 11 Wireshark CLI utilities (`tshark`, `dumpcap`, `sharkd`, `rawshark`, `editcap`, `mergecap`, `reordercap`, `capinfos`, `captype`, `text2pcap`, `mmdbresolve`) for Follow Streams (TCP/UDP/TLS/HTTP/HTTP3), Export Objects, RTP audio streams, I/O Graphs, Config Profiles, UATs, JSONC coloring rules & themes, PCAP slicing/dedup/merging, and persistent `.pcapng` comments.
- **Optional Per-Session Decryption**: Captures and `sharkd` sessions default to **`Encrypted (Metadata Only)`** (`tls.keylog_file` unset). Analysts can optionally attach a per-session `SSLKEYLOGFILE` under `data/keys/` (gitignored) via **Decryption Helper**; **Mask Auth & Cookies** defaults **ON**, and raw key material is excluded from CSV/JSON/PDF exports.

### 3. Detailed PCAP / PCAPNG File Analysis
Non-destructive 5-section forensic & traffic-health analysis exposed via `POST /api/pcap/{session_id}/analyze` and `GET /api/pcap/{session_id}/analysis` (persisted in SQLite `pcap_analyses`):
1. **File Integrity & Container Metadata**: Magic-byte validation (`pcap`, `pcapng`, `pcapng.zst`), SHA-256 digest, size, packet count, duration, link-layer encapsulation, snaplen/truncation warnings, capture comments, dropped packets, out-of-order timestamps, duplicate frames, and raw `capinfos` output.
2. **Protocol Hierarchy & Traffic Breakdown**: L2–L7 counts and byte shares, top TCP conversations, and top IP endpoints enriched with private/public scope and MAC OUI vendor lookup.
3. **Timing, Performance & Transport Diagnostics**: 5-second PPS/BPS rate buckets, inter-arrival time stats (`min`/`mean`/`median`/`max`/`std`), TCP retransmissions, duplicate ACKs, zero windows, SYN/SYN-ACK counts, RST/FIN ratio, and average ACK RTT.
4. **Application, DNS & Decryption Audit**: DNS query count, NXDOMAIN ratio, unusual record types (`TXT`/`NULL`/`ANY`), max query length, high-entropy subdomain count, TLS SNI hosts, HTTP extracted object inventory, and explicit decryption status badge (`Encrypted (Metadata Only)` vs. `Decrypted (Key Attached)`).
5. **Hybrid Threat Findings & Evidence Links**: Deduplicated rule + ML alerts mapped to MITRE ATT&CK tactics/techniques, copyable OS remediation commands (`ufw`, `iptables`, `netsh`), and one-click **Open in Deep Inspector** filter links.

### 4. Hybrid Detection Engine & Modern NDR
- **32 Shared Flow Features** (`ml/feature_spec.py` → `ml/artifacts/feature_columns.json`): packet/byte rates, IAT statistics, TCP flag ratios, vertical/horizontal fan-out, source-IP entropy, DNS query length, subdomain Shannon entropy, NXDOMAIN ratio, and TXT/NULL/ANY ratio.
- **Deterministic Rules & NDR Detectors**: Port Scan (vertical/horizontal/stealth SYN), TCP SYN Flood, DoS Spikes (PPS/BPS + ICMP/UDP floods), DNS Anomalies (DGA entropy/tunneling/NXDOMAIN bursts), **JA4/JA4S TLS fingerprinting**, **C2 Beaconing**, Lateral Movement (SMB/RDP/WinRM), Brute Force, ARP Spoofing, and Exfiltration ratio.
- **ML Inference (scikit-learn + ONNX Runtime)**: Multi-class **Random Forest** (`Normal`, `PortScan`, `SYNFlood`, `DoS`, `DNSAnomaly`) and unsupervised **Isolation Forest** anomaly scoring, exported to `.onnx` for fast batched inference (`< 1 ms` per 250 flows on RF) plus Active Learning feedback (`/api/ml/feedback`).
- **Alert Deduplication, Asset Inventory & Threat Intel**: 60s alert dedup (`count`, `first_seen`, `last_seen`), MITRE ATT&CK tags, passive MAC OUI vendor discovery, IP reputation feed import, toggleable **24-hour Baseline Learning Mode**, remediation snippets, webhooks (Slack/Discord/generic), and **Suricata EVE JSON** export (`/api/alerts/export/eve-json`).

### 5. Frontend Dashboard & Zero-Expertise UX
- **Tech Stack**: React + TypeScript + Vite + Tailwind CSS v4 + Recharts + Three.js (3D topology) + GSAP + Locomotive Scroll + `@tanstack/react-virtual` (virtualized packet tables) + Web Worker hex formatting.
- **First-Run Setup Wizard**: Auto-detects the default active NIC, checks capture tools/permissions, and provides 1-click **Demo Mode** fallback if capture privileges are unavailable.
- **3-Tier UI Mode Switcher**: **`Home / Student` | `Guided Lab` (default) | `SOC Pro`**.
- **9 SOC Views**: Overview, Live Monitor, **Deep Inspector (Wireshark Pro)**, Toolkit & Graphs, Alerts & Triage, Suspicious IPs, **PCAP Lab & Replay** (with **`Upload & Replay` | `File Analysis`** tabs), ML Insights, and Reports.

### 6. Exportable Reports
- **CSV**, **JSON**, and styled **ReportLab PDF** incident reports (with printable HTML fallback), plus **Suricata EVE JSON** export. Raw TLS key material is always excluded from exports.

---

## Project Structure

```text
NetSentinel/
├── backend/
│   ├── capture/          # live_capture, pcap_analyzer, pcap_forensics, replay_engine, sharkd_client, wireshark_engine, wireshark_suite
│   ├── engine/           # feature_extractor, rule_detectors, ndr_detectors, ml_detector, ip_profiler, threat_intel, remediation, pipeline
│   ├── reporting/        # CSV, JSON, PDF/HTML report generator
│   ├── routers/          # capture, pcap, wireshark, suite, dashboard, alerts, ips, ml, intel, reports
│   ├── config.py         # Pydantic settings & .env loader
│   ├── database.py       # SQLite WAL + periodic checkpointing
│   ├── duckdb_store.py   # Columnar packet header & flow index
│   ├── models.py         # SQLAlchemy ORM models (incl. PcapAnalysis)
│   ├── security.py       # Optional API_TOKEN auth middleware
│   ├── storage_manager.py# Zstd helpers & retention quota pruning
│   └── main.py           # FastAPI app + static frontend/dist serving
├── frontend/             # React + TypeScript + Vite + Tailwind v4 SOC dashboard
├── ml/                   # feature_spec.py, train.py, artifacts/ (.joblib + .onnx)
├── scripts/              # generate_sample_pcaps.py & helper scripts
├── tests/                # pytest unit & integration tests (37 tests)
├── data/                 # samples/, uploads/, live_captures/, duckdb/, exports/, keys/ (gitignored)
├── start.py              # Cross-platform single-port launcher
├── Dockerfile
└── docker-compose.yml
```

---

## Platform Setup

### Linux (Debian / Ubuntu / Kali)
```bash
# Install Wireshark CLI tools, Zstd, Python, and Node (Node only needed to rebuild frontend)
sudo apt update && sudo apt install -y tshark wireshark-common zstd libpcap-dev python3-venv nodejs npm

# Allow non-root live packet capture via dumpcap (log out/in after adding group)
sudo usermod -aG wireshark "$USER"
getcap /usr/bin/dumpcap
```

### macOS
```bash
brew install wireshark zstd python@3.13 node
brew install --cask wireshark-chmodbpf
```

### Windows (10 / 11)
1. Install **Wireshark** (check **Install Npcap** during setup).
2. Add Wireshark's install folder (usually `C:\Program Files\Wireshark`) to your system `PATH`.
3. Install **Python 3.11+** and **Node.js 20+**.
4. Create the virtual environment and install dependencies:
   ```powershell
   python -m venv .venv
   .venv\Scripts\activate
   pip install -r requirements.txt
   ```

---

## Quick Start (One Command — Single Port)

```bash
python3 start.py
```
This checks your `.venv` and Wireshark tools (`tshark`, `dumpcap`, `sharkd`, `editcap`, `mergecap`, `capinfos`, `zstd`), serves **both the API and the built React UI** at **`http://127.0.0.1:8000`**, and opens your browser.

### Docker (1-Command Lab Deployment)
```bash
docker compose up --build
```
*(Uses `network_mode: host` with `NET_RAW` / `NET_ADMIN` capabilities on Linux.)*

### Optional Developer Mode (Hot Reload)
```bash
./scripts/run_backend.sh    # API on http://127.0.0.1:8000
./scripts/run_frontend.sh   # Vite dev server on http://localhost:5173
```

---

## Key API Endpoints

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/api/health` | Tool availability, DuckDB/SQLite health, ML status |
| `GET/POST` | `/api/capture/interfaces`, `/start`, `/stop` | Live passive capture (`dumpcap` ring buffer + `tshark`) |
| `POST` | `/api/pcap/upload` | Validate & analyze uploaded `.pcap` / `.pcapng` |
| `POST` | `/api/pcap/{session_id}/analyze` | Run non-destructive 5-section forensic file analysis |
| `GET` | `/api/pcap/{session_id}/analysis` | Retrieve persisted forensic report |
| `POST` | `/api/pcap/{session_id}/comment`, `/edit`, `/merge` | Persistent `.pcapng` annotations & `editcap`/`mergecap` editing |
| `POST` | `/api/replay/start`, `/stop` | Stream sample/uploaded PCAPs over `WS /ws/live` |
| `GET` | `/api/wireshark/*`, `/api/suite/*` | Persistent `sharkd` inspection, filters, streams, objects, keys, profiles |
| `GET/PATCH` | `/api/alerts`, `/api/alerts/{id}`, `/api/ips` | Triage, MITRE metadata, remediation, Eve JSON export |
| `GET/POST` | `/api/ml/status`, `/retrain`, `/feedback` | Model metrics, retraining, and Active Learning queue |
| `POST` | `/api/reports/export?format=csv\|json\|pdf` | Export incident reports (raw keys excluded) |

---

## Demo Walkthrough

1. Open **`http://127.0.0.1:8000`** (use the First-Run Wizard to start live capture or 1-click **Demo Mode**).
2. Go to **PCAP Lab & Replay → Upload & Replay** and replay `mixed_attack_lab.pcap` at `5x` (or upload your own `.pcap` / `.pcapng`).
3. Switch to **PCAP Lab & Replay → File Analysis**, select the session, and click **Run Detailed Analysis** to inspect container integrity/SHA-256, protocol hierarchy, vendor-enriched endpoints, TCP diagnostics, DNS/TLS audit (`Encrypted (Metadata Only)` by default), and MITRE-tagged findings with **Open in Deep Inspector** links and raw `capinfos`/JSON in the **Advanced** drawer.
4. Open **Deep Inspector** for 3-pane packet tree/hex sync, live display filters, Follow Stream, and optional per-session keylog decryption.
5. Open **Alerts & Triage**, **Suspicious IPs**, **ML Insights** (note the honest **Synthetic Bootstrap Model** badge—import CIC-IDS2017/UNSW-NB15 CSV for benchmark training), and **Reports** for CSV/JSON/PDF/EVE JSON export.

---

## Testing & Verification

```bash
# Run full backend unit & integration test suite (37 tests)
PYTHONPATH=. .venv/bin/pytest -q

# Typecheck and build frontend
cd frontend
npx tsc --noEmit
npm run build
```

---

## Troubleshooting

- **`404 Not Found` on File Analysis after updating**: Stop any previously running `uvicorn` / `python3 start.py` process on port `8000` and restart `python3 start.py` so the latest routes and `frontend/dist` bundle are loaded.
- **`tshark: Couldn't run dumpcap: Operation not permitted`**: Add your user to the `wireshark` group and re-login on Linux, or use **PCAP Upload** / **Replay Demo Mode** without root privileges.
- **DuckDB lock error (`Conflicting lock is held`)**: Only one live server process should own `data/duckdb/netsentinel.duckdb` at a time. Tests automatically isolate DuckDB via `tests/conftest.py`.
- **ML Synthetic Bootstrap Badge**: Out of the box, models train on synthetic bootstrap data so startup works offline. Import CIC-IDS2017 or UNSW-NB15 CSV data in **ML Insights** for realistic evaluation.
- **PDF export fallback**: If ReportLab encounters a font/rendering issue, NetSentinel automatically generates a printable HTML fallback report and records it in `export_logs`.
