"""Persistent sharkd JSON-RPC 2.0 client and bounded LRU session pool.

Security:
- Linux/macOS: communicates strictly over a private Unix domain socket under /tmp.
- Windows: communicates strictly over localhost TCP 127.0.0.1.
- Never exposes sharkd directly to any external network interface.
"""

from __future__ import annotations

import asyncio
import json
import os
import platform
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from collections import OrderedDict
from pathlib import Path
from typing import Any

from backend.config import settings
from backend.storage_manager import decompress_zst_temp


class SharkdError(RuntimeError):
    """Raised when sharkd returns a JSON-RPC error or fails to respond."""

    def __init__(self, message: str, code: int = -1) -> None:
        super().__init__(message)
        self.code = code


class SharkdSession:
    """One persistent sharkd subprocess loaded with a single capture file (hot in memory)."""

    def __init__(
        self,
        session_key: str,
        pcap_path: Path,
        profile: str | None = None,
        conf_prefs: dict[str, str] | None = None,
    ) -> None:
        self.session_key = session_key
        self.original_path = pcap_path
        self.profile = profile
        self.conf_prefs = dict(conf_prefs or {})
        self._lock = threading.RLock()
        self._rpc_id = 0
        self._proc: subprocess.Popen[str] | None = None
        self._temp_dir: tempfile.TemporaryDirectory[str] | None = None
        self._sock_path: Path | None = None
        self.loaded_file: Path | None = None
        self.last_used = time.monotonic()
        self.status_cache: dict[str, Any] = {}
        self.closed = False
        self._sock = None
        self._rfile = None
        self._wfile = None

    def _next_id(self) -> int:
        self._rpc_id += 1
        return self._rpc_id

    def _ensure_readable_file(self) -> Path:
        if self.original_path.suffix == ".zst":
            self._temp_dir = tempfile.TemporaryDirectory(prefix="ns_sharkd_zst_")
            return decompress_zst_temp(self.original_path, Path(self._temp_dir.name))
        return self.original_path

    def start(self) -> None:
        sharkd_bin = shutil.which("sharkd")
        if not sharkd_bin:
            raise SharkdError("sharkd binary not found on PATH.")

        env = os.environ.copy()
        # Mount custom Lua dissectors directory cleanly without backend changes
        env["WIRESHARK_PLUGIN_DIR"] = str(settings.plugins_path)

        is_windows = platform.system().lower() == "windows"
        cmd = [sharkd_bin]
        if self.profile:
            cmd.extend(["-C", self.profile])

        if is_windows:
            import socket

            port = int(settings.sharkd_tcp_port)
            cmd.extend(["-a", f"tcp:127.0.0.1:{port}", "--foreground"])
            self._proc = subprocess.Popen(
                cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env
            )
            deadline = time.monotonic() + 5.0
            sock = None
            while time.monotonic() < deadline:
                try:
                    sock = socket.create_connection(("127.0.0.1", port), timeout=1.0)
                    break
                except OSError:
                    time.sleep(0.05)
            if sock is None:
                self.close()
                raise SharkdError("Failed to connect to local sharkd TCP socket.")
            self._sock = sock
            self._rfile = sock.makefile("r", encoding="utf-8")
            self._wfile = sock.makefile("w", encoding="utf-8")
        else:
            import socket

            sock_name = f"netsentinel_sharkd_{uuid.uuid4().hex[:10]}.sock"
            self._sock_path = Path(settings.sharkd_socket_dir) / sock_name
            if self._sock_path.exists():
                self._sock_path.unlink(missing_ok=True)
            cmd.extend(["-a", f"unix:{self._sock_path}", "--foreground"])
            self._proc = subprocess.Popen(
                cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env
            )
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if self._sock_path.exists():
                    try:
                        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                        sock.connect(str(self._sock_path))
                        self._sock = sock
                        self._rfile = sock.makefile("r", encoding="utf-8")
                        self._wfile = sock.makefile("w", encoding="utf-8")
                        break
                    except OSError:
                        time.sleep(0.03)
                else:
                    time.sleep(0.03)
            if self._sock is None:
                self.close()
                raise SharkdError("Failed to connect to local sharkd Unix socket.")

        # Apply decryption & protocol preferences BEFORE calling load
        for k, v in self.conf_prefs.items():
            try:
                self.call_sync("setconf", {"name": k, "value": str(v)})
            except SharkdError:
                pass

        target_file = self._ensure_readable_file()
        self.loaded_file = target_file
        self.call_sync("load", {"file": str(target_file)})
        self.status_cache = self.call_sync("status")
        self.last_used = time.monotonic()

    def call_sync(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Send one single-line JSON-RPC 2.0 request terminated with newline and parse response."""
        with self._lock:
            if self.closed or self._wfile is None or self._rfile is None:
                raise SharkdError("sharkd session is closed.")
            req_id = self._next_id()
            payload: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
            if params:
                payload["params"] = params
            line = json.dumps(payload, separators=(",", ":")) + "\n"
            self._wfile.write(line)
            self._wfile.flush()
            resp_line = self._rfile.readline()
            if not resp_line:
                raise SharkdError(f"sharkd closed connection while executing '{method}'.")
            self.last_used = time.monotonic()
            data = json.loads(resp_line)
            if "error" in data:
                err = data["error"]
                raise SharkdError(err.get("message", "sharkd RPC error"), code=int(err.get("code", -1)))
            return data.get("result", {})

    # --- High-level typed RPC wrappers (respecting sharkd 4.6 quirks) ---

    def frames(
        self,
        display_filter: str | None = None,
        skip: int = 0,
        limit: int = 200,
        refs: list[int] | None = None,
    ) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"limit": int(limit)}
        # sharkd quirk: skip=0 returns -32600 ("must be a positive integer")
        if skip and skip > 0:
            params["skip"] = int(skip)
        if display_filter and display_filter.strip():
            params["filter"] = display_filter.strip()
        if refs:
            params["refs"] = refs
        res = self.call_sync("frames", params)
        return res if isinstance(res, list) else []

    def frame(
        self,
        frame_number: int,
        proto: bool = True,
        include_bytes: bool = False,
        columns: bool = False,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"frame": int(frame_number)}
        if proto:
            params["proto"] = True
        # sharkd quirk: omit "bytes" key completely when not desired ("bytes": false still returns them!)
        if include_bytes:
            params["bytes"] = True
        if columns:
            params["columns"] = True
        return self.call_sync("frame", params)

    def check(self, display_filter: str) -> dict[str, Any]:
        try:
            self.call_sync("check", {"filter": display_filter})
            return {"valid": True, "error": None}
        except SharkdError as exc:
            return {"valid": False, "error": str(exc)}

    def complete(self, field_prefix: str) -> list[dict[str, Any]]:
        res = self.call_sync("complete", {"field": field_prefix})
        return res.get("field", []) if isinstance(res, dict) else []

    def follow(self, proto: str, stream_filter: str) -> dict[str, Any]:
        return self.call_sync("follow", {"follow": proto, "filter": stream_filter})

    def tap(self, taps: list[str]) -> dict[str, Any]:
        params = {f"tap{i}": t for i, t in enumerate(taps)}
        return self.call_sync("tap", params)

    def download(self, token: str) -> dict[str, Any]:
        return self.call_sync("download", {"token": token})

    def iograph(self, interval: float = 1.0, graphs: list[str] | None = None, filters: list[str] | None = None) -> dict[str, Any]:
        params: dict[str, Any] = {"interval": max(1, int(round(interval)))}
        for i, g in enumerate(graphs or ["packets"]):
            params[f"graph{i}"] = g
        for i, f in enumerate(filters or []):
            if f:
                params[f"filter{i}"] = f
        return self.call_sync("iograph", params)

    def intervals(self, interval: int = 1000, display_filter: str | None = None) -> dict[str, Any]:
        params: dict[str, Any] = {"interval": int(interval)}
        if display_filter:
            params["filter"] = display_filter
        return self.call_sync("intervals", params)

    def dumpconf(self, pref: str | None = None) -> dict[str, Any]:
        params = {"pref": pref} if pref else None
        return self.call_sync("dumpconf", params)

    def setconf(self, name: str, value: str) -> dict[str, Any]:
        return self.call_sync("setconf", {"name": name, "value": str(value)})

    def setcomment(self, frame_number: int, comment: str) -> dict[str, Any]:
        return self.call_sync("setcomment", {"frame": int(frame_number), "comment": comment})

    def close(self) -> None:
        with self._lock:
            if self.closed:
                return
            self.closed = True
            try:
                if self._wfile and self._rfile:
                    self._wfile.write(json.dumps({"jsonrpc": "2.0", "id": self._next_id(), "method": "bye"}) + "\n")
                    self._wfile.flush()
            except Exception:
                pass
            for f in (self._rfile, self._wfile, self._sock):
                try:
                    if f:
                        f.close()
                except Exception:
                    pass
            self._rfile = self._wfile = self._sock = None
            if self._proc and self._proc.poll() is None:
                try:
                    self._proc.terminate()
                    self._proc.wait(timeout=2.0)
                except Exception:
                    try:
                        self._proc.kill()
                    except Exception:
                        pass
            self._proc = None
            if self._sock_path and self._sock_path.exists():
                try:
                    self._sock_path.unlink(missing_ok=True)
                except OSError:
                    pass
            if self._temp_dir is not None:
                try:
                    self._temp_dir.cleanup()
                except Exception:
                    pass
                self._temp_dir = None


class SharkdPool:
    """Bounded LRU pool of active sharkd sessions (keeps RAM bounded on 8 GB hosts)."""

    def __init__(self, max_sessions: int | None = None) -> None:
        self._max = max_sessions or settings.sharkd_max_sessions
        self._lock = threading.RLock()
        self._pool: OrderedDict[str, SharkdSession] = OrderedDict()

    @staticmethod
    def is_available() -> bool:
        return bool(shutil.which("sharkd"))

    def _make_key(self, pcap_path: Path, profile: str | None, conf_prefs: dict[str, str] | None) -> str:
        stat = pcap_path.stat()
        prefs_sig = json.dumps(sorted((conf_prefs or {}).items()))
        return f"{pcap_path.resolve()}|{stat.st_mtime_ns}|{stat.st_size}|{profile or ''}|{prefs_sig}"

    def get_session(
        self,
        pcap_path: Path,
        profile: str | None = None,
        conf_prefs: dict[str, str] | None = None,
    ) -> SharkdSession:
        key = self._make_key(pcap_path, profile, conf_prefs)
        with self._lock:
            existing = self._pool.get(key)
            if existing is not None and not existing.closed:
                self._pool.move_to_end(key)
                existing.last_used = time.monotonic()
                return existing

            # Evict oldest idle session(s) when pool is full
            while len(self._pool) >= max(1, self._max):
                _old_key, old_sess = self._pool.popitem(last=False)
                old_sess.close()

            sess = SharkdSession(key, pcap_path, profile=profile, conf_prefs=conf_prefs)
            sess.start()
            self._pool[key] = sess
            return sess

    async def get_session_async(
        self,
        pcap_path: Path,
        profile: str | None = None,
        conf_prefs: dict[str, str] | None = None,
    ) -> SharkdSession:
        return await asyncio.to_thread(self.get_session, pcap_path, profile, conf_prefs)

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "available": self.is_available(),
                "max_sessions": self._max,
                "active_sessions": len(self._pool),
                "sessions": [
                    {
                        "file": s.original_path.name,
                        "profile": s.profile,
                        "frames": s.status_cache.get("frames", 0),
                        "idle_sec": round(time.monotonic() - s.last_used, 1),
                    }
                    for s in self._pool.values()
                ],
            }

    def close_all(self) -> None:
        with self._lock:
            for _k, sess in list(self._pool.items()):
                sess.close()
            self._pool.clear()


sharkd_pool = SharkdPool()
