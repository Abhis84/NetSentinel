#!/usr/bin/env python3
"""Cross-platform one-click launcher for NetSentinel (single server serving API + built UI)."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def ensure_venv() -> Path:
    venv_dir = ROOT / ".venv"
    py = venv_dir / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if not py.is_file():
        print("[NetSentinel] Creating Python virtual environment…")
        subprocess.check_call([sys.executable, "-m", "venv", str(venv_dir)])
        subprocess.check_call([str(py), "-m", "pip", "install", "-r", str(ROOT / "requirements.txt")])
    return py


def main() -> None:
    py = ensure_venv()
    for tool in ("tshark", "dumpcap", "sharkd", "editcap", "mergecap", "zstd"):
        found = shutil.which(tool)
        print(f"  [{'OK' if found else '--'}] {tool}: {found or 'not found'}")

    host = os.environ.get("NETSENTINEL_HOST", "127.0.0.1")
    port = os.environ.get("NETSENTINEL_PORT", "8000")
    url = f"http://{host}:{port}"

    def _open() -> None:
        time.sleep(1.8)
        try:
            webbrowser.open(url)
        except Exception:
            pass

    threading.Thread(target=_open, daemon=True).start()
    print(f"\n[NetSentinel] Starting unified server at {url} (Ctrl+C to stop)")
    uvicorn_bin = py.parent / ("uvicorn.exe" if os.name == "nt" else "uvicorn")
    cmd = [str(uvicorn_bin if uvicorn_bin.exists() else py)]
    if not uvicorn_bin.exists():
        cmd.extend(["-m", "uvicorn"])
    cmd.extend(["backend.main:app", "--host", host, "--port", port])
    os.execv(cmd[0], cmd)


if __name__ == "__main__":
    main()
