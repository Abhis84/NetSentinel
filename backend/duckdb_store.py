"""Embedded DuckDB columnar packet-header & flow index (decouples high-rate writes from SQLite)."""

from __future__ import annotations

import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import duckdb
import pandas as pd

from backend.config import settings


class DuckDBPacketStore:
    """Thread-safe columnar store for packet headers and 5s bidirectional flow summaries."""

    def __init__(self, db_path: Path | None = None) -> None:
        self._path = db_path
        self._lock = threading.RLock()
        self._conn: duckdb.DuckDBPyConnection | None = None

    def _get_path(self) -> Path:
        return self._path or settings.duckdb_file

    def _conn_or_init(self) -> duckdb.DuckDBPyConnection:
        with self._lock:
            target = self._get_path()
            if self._conn is None:
                target.parent.mkdir(parents=True, exist_ok=True)
                self._conn = duckdb.connect(str(target))
                self._init_schema(self._conn)
            return self._conn

    def reconfigure(self, db_path: Path | str) -> None:
        """Re-point the store (primarily used by isolated pytest fixtures)."""
        with self._lock:
            self.close()
            self._path = Path(db_path)
            self._conn = duckdb.connect(str(self._path))
            self._init_schema(self._conn)

    @staticmethod
    def _init_schema(conn: duckdb.DuckDBPyConnection) -> None:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS packet_headers (
                session_id INTEGER,
                frame_no BIGINT,
                ts DOUBLE,
                src_ip VARCHAR,
                dst_ip VARCHAR,
                src_port INTEGER,
                dst_port INTEGER,
                proto VARCHAR,
                tcp_flags VARCHAR,
                length INTEGER,
                info VARCHAR,
                dns_query VARCHAR,
                dns_qtype VARCHAR,
                dns_rcode INTEGER,
                pcap_file VARCHAR,
                byte_offset BIGINT,
                process_name VARCHAR,
                pid INTEGER,
                is_flagged BOOLEAN
            );
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS flow_summaries (
                session_id INTEGER,
                window_start DOUBLE,
                window_end DOUBLE,
                src_ip VARCHAR,
                dst_ip VARCHAR,
                src_port INTEGER,
                dst_port INTEGER,
                proto VARCHAR,
                packet_count INTEGER,
                byte_count INTEGER,
                duration_ms DOUBLE,
                rf_label VARCHAR,
                rf_confidence DOUBLE,
                if_anomaly_score DOUBLE
            );
        """)

    def insert_packet_headers(self, rows: list[dict[str, Any]]) -> int:
        if not rows:
            return 0
        cols = [
            "session_id", "frame_no", "ts", "src_ip", "dst_ip", "src_port", "dst_port",
            "proto", "tcp_flags", "length", "info", "dns_query", "dns_qtype", "dns_rcode",
            "pcap_file", "byte_offset", "process_name", "pid", "is_flagged",
        ]
        df = pd.DataFrame(rows, columns=cols)
        with self._lock:
            conn = self._conn_or_init()
            conn.register("_ns_pkt_batch", df)
            try:
                conn.execute(f"INSERT INTO packet_headers SELECT {', '.join(cols)} FROM _ns_pkt_batch")
            finally:
                conn.unregister("_ns_pkt_batch")
        return len(rows)

    def insert_flow_summaries(self, rows: list[dict[str, Any]]) -> int:
        if not rows:
            return 0
        cols = [
            "session_id", "window_start", "window_end", "src_ip", "dst_ip", "src_port",
            "dst_port", "proto", "packet_count", "byte_count", "duration_ms",
            "rf_label", "rf_confidence", "if_anomaly_score",
        ]
        df = pd.DataFrame(rows, columns=cols)
        with self._lock:
            conn = self._conn_or_init()
            conn.register("_ns_flow_batch", df)
            try:
                conn.execute(f"INSERT INTO flow_summaries SELECT {', '.join(cols)} FROM _ns_flow_batch")
            finally:
                conn.unregister("_ns_flow_batch")
        return len(rows)

    def query_packets(
        self,
        session_id: int | None = None,
        protocol: str | None = None,
        ip: str | None = None,
        port: int | None = None,
        flagged_only: bool = False,
        ts_start: float | None = None,
        ts_end: float | None = None,
        limit: int = 150,
        offset: int = 0,
    ) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = []
        if session_id is not None:
            clauses.append("session_id = ?")
            params.append(int(session_id))
        if protocol and protocol.upper() != "ALL":
            clauses.append("proto = ?")
            params.append(protocol.upper())
        if ip and ip.strip():
            pat = f"%{ip.strip()}%"
            clauses.append("(src_ip LIKE ? OR dst_ip LIKE ?)")
            params.extend([pat, pat])
        if port is not None:
            clauses.append("(src_port = ? OR dst_port = ?)")
            params.extend([int(port), int(port)])
        if flagged_only:
            clauses.append("is_flagged = TRUE")
        if ts_start is not None:
            clauses.append("ts >= ?")
            params.append(float(ts_start))
        if ts_end is not None:
            clauses.append("ts <= ?")
            params.append(float(ts_end))

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            conn = self._conn_or_init()
            total = int(conn.execute(f"SELECT COUNT(*) FROM packet_headers {where_sql}", params).fetchone()[0])
            rows = conn.execute(
                f"""
                SELECT session_id, frame_no, ts, src_ip, dst_ip, src_port, dst_port,
                       proto, length, tcp_flags, info, dns_query, dns_qtype, dns_rcode,
                       pcap_file, byte_offset, process_name, pid, is_flagged
                FROM packet_headers
                {where_sql}
                ORDER BY ts DESC, frame_no DESC
                LIMIT ? OFFSET ?
                """,
                [*params, int(limit), int(offset)],
            ).fetchall()

        items = []
        for idx, r in enumerate(rows):
            items.append({
                "id": int(r[1] or (offset + idx + 1)),
                "session_id": int(r[0]),
                "frame_no": int(r[1]),
                "timestamp": datetime.fromtimestamp(float(r[2] or 0.0), tz=timezone.utc).isoformat(),
                "src_ip": r[3] or "",
                "dst_ip": r[4] or "",
                "src_port": int(r[5]) if r[5] is not None else None,
                "dst_port": int(r[6]) if r[6] is not None else None,
                "protocol": r[7] or "Other",
                "length": int(r[8] or 0),
                "tcp_flags": r[9] or None,
                "info": r[10] or "",
                "dns_query": r[11] or None,
                "dns_qtype": r[12] or None,
                "dns_rcode": int(r[13]) if r[13] is not None else None,
                "pcap_file": r[14] or None,
                "byte_offset": int(r[15]) if r[15] is not None else 0,
                "process_name": r[16] or None,
                "pid": int(r[17]) if r[17] is not None else None,
                "is_flagged": bool(r[18]),
            })
        return {"total": total, "items": items}

    def stats_summary(self, session_id: int | None = None) -> dict[str, Any]:
        where = "WHERE session_id = ?" if session_id is not None else ""
        params = [int(session_id)] if session_id is not None else []
        with self._lock:
            conn = self._conn_or_init()
            pkt_cnt, byte_cnt = conn.execute(
                f"SELECT COUNT(*), COALESCE(SUM(length), 0) FROM packet_headers {where}",
                params,
            ).fetchone()
            flow_cnt = conn.execute(
                f"SELECT COUNT(*) FROM flow_summaries {where}",
                params,
            ).fetchone()[0]
            anom_cnt = conn.execute(
                f"SELECT COUNT(*) FROM flow_summaries {where + (' AND ' if where else 'WHERE ')} if_anomaly_score >= 0.62",
                params,
            ).fetchone()[0]
            timeline_rows = conn.execute(
                f"""
                SELECT CAST(FLOOR(ts / 5.0) * 5 AS BIGINT) AS bucket,
                       COUNT(*) AS packets,
                       COALESCE(SUM(length), 0) AS bytes
                FROM packet_headers
                {where}
                GROUP BY bucket
                ORDER BY bucket DESC
                LIMIT 40
                """,
                params,
            ).fetchall()

        timeline = [
            {
                "time": datetime.fromtimestamp(float(b), tz=timezone.utc).strftime("%H:%M:%S"),
                "ts": int(b),
                "packets": int(p),
                "bytes": int(bt),
                "alerts": 0,
            }
            for b, p, bt in reversed(timeline_rows)
        ]
        return {
            "total_packets": int(pkt_cnt or 0),
            "total_bytes": int(byte_cnt or 0),
            "total_flows": int(flow_cnt or 0),
            "anomalous_flows": int(anom_cnt or 0),
            "timeline": timeline,
        }

    def protocol_breakdown(self, session_id: int | None = None) -> dict[str, Any]:
        where = "WHERE session_id = ?" if session_id is not None else ""
        params = [int(session_id)] if session_id is not None else []
        with self._lock:
            conn = self._conn_or_init()
            rows = conn.execute(
                f"""
                SELECT proto, COUNT(*) AS packets, COALESCE(SUM(length), 0) AS bytes
                FROM packet_headers
                {where}
                GROUP BY proto
                """,
                params,
            ).fetchall()
            trend_rows = conn.execute(
                f"""
                SELECT CAST(FLOOR(ts / 5.0) * 5 AS BIGINT) AS bucket,
                       proto,
                       COUNT(*) AS packets
                FROM packet_headers
                {where}
                GROUP BY bucket, proto
                ORDER BY bucket ASC
                """,
                params,
            ).fetchall()
        counts_map = {r[0]: {"packets": int(r[1]), "bytes": int(r[2])} for r in rows}
        trend_map: dict[int, dict[str, Any]] = {}
        for b, proto, cnt in trend_rows:
            entry = trend_map.setdefault(int(b), {"time": datetime.fromtimestamp(float(b), tz=timezone.utc).strftime("%H:%M:%S")})
            entry[proto] = int(cnt)
        trend = [trend_map[k] for k in sorted(trend_map.keys())][-30:]
        return {"counts": counts_map, "trend": trend}

    def query_flows(self, session_id: int | None = None, limit: int = 100, offset: int = 0) -> list[dict[str, Any]]:
        where = "WHERE session_id = ?" if session_id is not None else ""
        params = [int(session_id)] if session_id is not None else []
        with self._lock:
            conn = self._conn_or_init()
            rows = conn.execute(
                f"""
                SELECT session_id, window_start, window_end, src_ip, dst_ip, src_port, dst_port,
                       proto, packet_count, byte_count, duration_ms, rf_label, rf_confidence, if_anomaly_score
                FROM flow_summaries
                {where}
                ORDER BY window_end DESC
                LIMIT ? OFFSET ?
                """,
                [*params, int(limit), int(offset)],
            ).fetchall()
        return [
            {
                "id": offset + i + 1,
                "session_id": int(r[0]),
                "window_start": datetime.fromtimestamp(float(r[1]), tz=timezone.utc).isoformat(),
                "window_end": datetime.fromtimestamp(float(r[2]), tz=timezone.utc).isoformat(),
                "src_ip": r[3],
                "dst_ip": r[4],
                "src_port": int(r[5]) if r[5] is not None else None,
                "dst_port": int(r[6]) if r[6] is not None else None,
                "protocol": r[7],
                "packet_count": int(r[8]),
                "byte_count": int(r[9]),
                "duration_ms": float(r[10]),
                "rf_label": r[11],
                "rf_confidence": float(r[12]) if r[12] is not None else None,
                "if_anomaly_score": float(r[13]) if r[13] is not None else None,
            }
            for i, r in enumerate(rows)
        ]

    def total_packet_count(self) -> int:
        with self._lock:
            conn = self._conn_or_init()
            return int(conn.execute("SELECT COUNT(*) FROM packet_headers").fetchone()[0])

    def prune_older_than(self, cutoff_epoch: float) -> int:
        with self._lock:
            conn = self._conn_or_init()
            before = int(conn.execute("SELECT COUNT(*) FROM packet_headers").fetchone()[0])
            conn.execute("DELETE FROM packet_headers WHERE ts < ?", [float(cutoff_epoch)])
            conn.execute("DELETE FROM flow_summaries WHERE window_end < ?", [float(cutoff_epoch)])
            after = int(conn.execute("SELECT COUNT(*) FROM packet_headers").fetchone()[0])
            return max(0, before - after)

    def prune_pcap_file(self, file_name: str) -> int:
        with self._lock:
            conn = self._conn_or_init()
            before = int(conn.execute("SELECT COUNT(*) FROM packet_headers").fetchone()[0])
            conn.execute("DELETE FROM packet_headers WHERE pcap_file = ?", [file_name])
            after = int(conn.execute("SELECT COUNT(*) FROM packet_headers").fetchone()[0])
            return max(0, before - after)

    def export_parquet(self, out_path: Path, session_id: int | None = None) -> Path:
        where = f"WHERE session_id = {int(session_id)}" if session_id is not None else ""
        with self._lock:
            conn = self._conn_or_init()
            conn.execute(f"COPY (SELECT * FROM packet_headers {where}) TO '{out_path}' (FORMAT PARQUET, COMPRESSION ZSTD)")
        return out_path

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                except Exception:
                    pass
                self._conn = None


duckdb_store = DuckDBPacketStore()
