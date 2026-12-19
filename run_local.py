"""One-command local launcher for NIDS-Sentinel backend API and web dashboard."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
API_HOST = os.getenv("NIDS_API_HOST", "127.0.0.1")
API_PORT = os.getenv("NIDS_API_PORT", "8005")
WEB_HOST = os.getenv("NIDS_WEB_HOST", "127.0.0.1")
WEB_PORT = os.getenv("NIDS_WEB_PORT", "8081")


def _wait_for_url(url: str, timeout_sec: float = 30.0) -> bool:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as resp:
                if 200 <= resp.status < 500:
                    return True
        except (urllib.error.URLError, TimeoutError, OSError):
            time.sleep(0.35)
    return False


def main() -> int:
    dist_index = ROOT_DIR / "app" / "dist" / "index.html"
    if not dist_index.is_file():
        print("[NIDS-Sentinel] Warning: app/dist/index.html not found; build with `npx expo export -p web` inside app/.")

    env = os.environ.copy()
    env.setdefault("NIDS_WEB_HOST", WEB_HOST)
    env.setdefault("NIDS_WEB_PORT", WEB_PORT)
    env.setdefault("NIDS_API_ORIGIN", f"http://{API_HOST}:{API_PORT}")

    backend_cmd = [
        sys.executable,
        "-m",
        "uvicorn",
        "backend.api.main:app",
        "--host",
        API_HOST,
        "--port",
        API_PORT,
    ]
    if os.name == "nt":
        # Avoid Python/Windows ProactorEventLoop closing the listening socket on WinError 64.
        backend_cmd.extend(["--loop", "asyncio:SelectorEventLoop"])
    web_cmd = [sys.executable, str(ROOT_DIR / "app" / "serve_web.py")]

    print(f"[NIDS-Sentinel] Starting FastAPI backend on http://{API_HOST}:{API_PORT} ...")
    backend_proc = subprocess.Popen(backend_cmd, cwd=str(ROOT_DIR), env=env)
    print(f"[NIDS-Sentinel] Starting web dashboard on http://{WEB_HOST}:{WEB_PORT} ...")
    web_proc = subprocess.Popen(web_cmd, cwd=str(ROOT_DIR), env=env)

    try:
        if _wait_for_url(f"http://{API_HOST}:{API_PORT}/api/health", timeout_sec=45.0):
            print(f"[NIDS-Sentinel] Ready! Open http://{WEB_HOST}:{WEB_PORT} in your browser.")
        else:
            print("[NIDS-Sentinel] Backend is still starting; check console logs above.")

        while True:
            if backend_proc.poll() is not None:
                return backend_proc.returncode or 1
            if web_proc.poll() is not None:
                return web_proc.returncode or 1
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\n[NIDS-Sentinel] Shutting down...")
        return 0
    finally:
        for proc in (web_proc, backend_proc):
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM) if os.name != "nt" else proc.terminate()
        for proc in (web_proc, backend_proc):
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
