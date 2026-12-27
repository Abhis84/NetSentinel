"""Offline MAC OUI vendor lookup, IP reputation feed (DuckDB), and 24-hour baseline learning mode."""

from __future__ import annotations

import json
import threading
import time
from collections import Counter
from typing import Any

from backend.duckdb_store import duckdb_store

# Starter offline IEEE MAC OUI vendor table (load full oui.txt via load_oui_text())
STARTER_OUI: dict[str, str] = {
    "00:1A:2B": "Ayecom / Lab",
    "00:1C:B3": "Apple",
    "3C:22:FB": "Apple",
    "A4:83:E7": "Apple",
    "F0:18:98": "Apple",
    "00:1B:63": "Apple",
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    "50:C7:BF": "TP-Link",
    "B0:BE:76": "TP-Link",
    "C0:25:E9": "TP-Link",
    "00:1B:21": "Intel",
    "3C:97:0E": "Intel",
    "8C:8D:28": "Intel",
    "00:50:56": "VMware",
    "08:00:27": "VirtualBox",
    "00:1A:A0": "Dell",
    "18:03:73": "Dell",
    "00:14:22": "Dell",
    "24:0A:C4": "Espressif (IoT)",
    "30:AE:A4": "Espressif (IoT)",
    "F4:F5:D8": "Google",
    "3C:5A:B4": "Google",
    "00:00:0C": "Cisco",
    "00:1B:D5": "Cisco",
    "00:09:5B": "Netgear",
    "A0:63:91": "Netgear",
    "28:39:5E": "Samsung",
    "00:16:32": "Samsung",
    "02:00:00": "Local/Synthetic Lab",
}

# Documentation/test starter reputation list (users can load FireHOL/Emerging Threats CSV/netset)
STARTER_REPUTATION: list[tuple[str, str, int]] = [
    ("198.51.100.66", "doc_example_malicious", 90),
    ("203.0.113.99", "doc_example_scanner", 80),
]


class ThreatIntelEngine:
    """Thread-safe DuckDB-backed MAC OUI lookup & IP reputation feed."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._init_path: Any = None

    def ensure_initialized(self) -> None:
        with self._lock:
            cur_path = duckdb_store._get_path()
            if self._init_path == cur_path:
                return
            conn = duckdb_store._conn_or_init()
            conn.execute("""
                CREATE TABLE IF NOT EXISTS mac_oui (
                    prefix VARCHAR PRIMARY KEY,
                    vendor VARCHAR
                );
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS ip_reputation (
                    ip VARCHAR PRIMARY KEY,
                    source VARCHAR,
                    score INTEGER
                );
            """)
            count = conn.execute("SELECT COUNT(*) FROM mac_oui").fetchone()[0]
            if count == 0:
                conn.executemany(
                    "INSERT OR REPLACE INTO mac_oui VALUES (?, ?)",
                    list(STARTER_OUI.items()),
                )
            rep_count = conn.execute("SELECT COUNT(*) FROM ip_reputation").fetchone()[0]
            if rep_count == 0:
                conn.executemany(
                    "INSERT OR REPLACE INTO ip_reputation VALUES (?, ?, ?)",
                    STARTER_REPUTATION,
                )
            self._init_path = cur_path

    def lookup_mac_vendor(self, mac: str | None) -> str:
        if not mac:
            return "Unknown"
        self.ensure_initialized()
        norm = mac.upper().replace("-", ":")
        prefix = ":".join(norm.split(":")[:3])
        if len(prefix) != 8:
            return "Unknown"
        conn = duckdb_store._conn_or_init()
        row = conn.execute("SELECT vendor FROM mac_oui WHERE prefix = ?", [prefix]).fetchone()
        return row[0] if row else "Unknown"

    def lookup_ip_reputation(self, ip: str) -> dict[str, Any] | None:
        if not ip:
            return None
        self.ensure_initialized()
        conn = duckdb_store._conn_or_init()
        row = conn.execute("SELECT source, score FROM ip_reputation WHERE ip = ?", [ip.strip()]).fetchone()
        if not row:
            return None
        return {"ip": ip, "source": row[0], "score": int(row[1])}

    def load_ip_feed_text(self, text: str, source: str = "custom_feed", score: int = 85) -> int:
        """Import plain-text IP list (FireHOL / Emerging Threats style, ignores # comments & empty lines)."""
        self.ensure_initialized()
        rows: list[tuple[str, str, int]] = []
        for raw in text.splitlines():
            line = raw.strip().split("#", 1)[0].strip()
            if line and "/" not in line and len(line) <= 45:
                rows.append((line, source, int(score)))
        if not rows:
            return 0
        conn = duckdb_store._conn_or_init()
        conn.executemany("INSERT OR REPLACE INTO ip_reputation VALUES (?, ?, ?)", rows)
        return len(rows)

    def stats(self) -> dict[str, int]:
        self.ensure_initialized()
        conn = duckdb_store._conn_or_init()
        oui_n = int(conn.execute("SELECT COUNT(*) FROM mac_oui").fetchone()[0])
        rep_n = int(conn.execute("SELECT COUNT(*) FROM ip_reputation").fetchone()[0])
        return {"oui_vendors": oui_n, "reputation_ips": rep_n}


class BaselineLearner:
    """24-hour toggleable baseline learning mode suppressing false positives from normal LAN devices."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.enabled: bool = False
        self.started_at: float | None = None
        self.sensitivity: str = "balanced"  # relaxed | balanced | strict
        self.normal_ips: Counter[str] = Counter()
        self.normal_ports: Counter[int] = Counter()
        self.normal_domains: Counter[str] = Counter()

    def toggle(self, enabled: bool) -> dict[str, Any]:
        with self._lock:
            self.enabled = bool(enabled)
            if enabled and self.started_at is None:
                self.started_at = time.time()
            return self.status()

    def set_sensitivity(self, level: str) -> dict[str, Any]:
        lv = level.lower().strip()
        if lv not in ("relaxed", "balanced", "strict"):
            raise ValueError("Sensitivity must be relaxed, balanced, or strict.")
        with self._lock:
            self.sensitivity = lv
            return self.status()

    def observe(self, src_ip: str, dst_port: int | None = None, dns_query: str | None = None) -> None:
        with self._lock:
            if not self.enabled:
                return
            if src_ip:
                self.normal_ips[src_ip] += 1
            if dst_port is not None:
                self.normal_ports[int(dst_port)] += 1
            if dns_query:
                self.normal_domains[dns_query.lower().strip()] += 1

    def is_baselined_ip(self, ip: str) -> bool:
        with self._lock:
            return self.normal_ips.get(ip, 0) >= 20

    def status(self) -> dict[str, Any]:
        with self._lock:
            elapsed_hrs = ((time.time() - self.started_at) / 3600.0) if self.started_at else 0.0
            return {
                "enabled": self.enabled,
                "sensitivity": self.sensitivity,
                "elapsed_hours": round(elapsed_hrs, 2),
                "target_hours": 24,
                "learned_ips": len(self.normal_ips),
                "learned_ports": len(self.normal_ports),
                "learned_domains": len(self.normal_domains),
                "top_ips": [ip for ip, _ in self.normal_ips.most_common(15)],
                "top_ports": [p for p, _ in self.normal_ports.most_common(15)],
                "top_domains": [d for d, _ in self.normal_domains.most_common(15)],
            }


threat_intel = ThreatIntelEngine()
baseline_learner = BaselineLearner()
