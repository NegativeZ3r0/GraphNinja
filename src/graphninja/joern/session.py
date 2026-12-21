"""Lifecycle manager for a hot Joern server session backed by a compiled CPG."""

from __future__ import annotations

import os
import secrets
import socket
import subprocess
import time
from io import TextIOWrapper
from pathlib import Path
from typing import Any

from rich.console import Console

from graphninja.config import GraphNinjaSettings
from graphninja.joern.client import JoernHTTPClient, JoernQueryError
from graphninja.joern.queries import build_import_cpg_query

_console = Console()


def _pick_free_port(host: str) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def _is_port_open(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.5):
            return True
    except OSError:
        return False


class JoernSession:
    """Context manager that starts `joern --server`, loads `cpg.bin`, and serves fast queries."""

    def __init__(self, settings: GraphNinjaSettings, cpg_path: Path) -> None:
        self._settings = settings
        self._cpg_path = cpg_path.resolve()
        self._proc: subprocess.Popen[str] | None = None
        self._client: JoernHTTPClient | None = None
        self._log_file: TextIOWrapper | None = None
        self._log_path = self._cpg_path.parent / "joern-server.log"

    @property
    def client(self) -> JoernHTTPClient:
        if self._client is None:
            raise RuntimeError(
                "JoernSession has not been started. Use `with JoernSession(...)`."
            )
        return self._client

    def _tail_log(self, max_chars: int = 1500) -> str:
        if self._log_file is not None:
            self._log_file.flush()
        if not self._log_path.is_file():
            return "(log file not created)"
        text = self._log_path.read_text(encoding="utf-8", errors="replace").strip()
        return text[-max_chars:] if text else "(log file is empty)"

    def start(self) -> JoernSession:
        env = os.environ.copy()
        env["JAVA_OPTS"] = self._settings.joern_java_opts

        port = self._settings.joern_server_port or _pick_free_port(
            self._settings.joern_server_host
        )
        auth_user = "graphninja"
        auth_pass = secrets.token_urlsafe(24)
        cmd = [
            self._settings.joern_bin,
            "--server",
            "--server-host",
            self._settings.joern_server_host,
            "--server-port",
            str(port),
            "--server-auth-username",
            auth_user,
            "--server-auth-password",
            auth_pass,
        ]

        _console.print(
            f"  Starting Joern server on {self._settings.joern_server_host}:{port} "
            f"(log: `{self._log_path}`)..."
        )
        self._log_file = self._log_path.open("w", encoding="utf-8")
        self._proc = subprocess.Popen(
            cmd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=self._log_file,
            stderr=subprocess.STDOUT,
            text=True,
        )
        self._client = JoernHTTPClient(
            host=self._settings.joern_server_host,
            port=port,
            timeout_s=float(self._settings.joern_query_timeout_s),
            auth=(auth_user, auth_pass),
        )

        started = time.monotonic()
        deadline = started + self._settings.joern_startup_timeout_s
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                log_tail = self._tail_log()
                self.stop()
                raise JoernQueryError(f"Joern server exited early:\n{log_tail}")
            if (
                _is_port_open(self._settings.joern_server_host, port)
                and self._client.ping()
            ):
                break
            time.sleep(1.0)
        else:
            log_tail = self._tail_log()
            self.stop()
            raise TimeoutError(
                f"Joern server did not become ready within {self._settings.joern_startup_timeout_s}s.\n"
                f"Log tail:\n{log_tail}"
            )

        _console.print(
            f"  Joern server ready in {time.monotonic() - started:.1f}s; loading `cpg.bin`..."
        )
        load_start = time.monotonic()
        self._client.execute_raw(build_import_cpg_query(str(self._cpg_path)))
        _console.print(f"  Loaded `cpg.bin` in {time.monotonic() - load_start:.1f}s.")
        return self

    def query_json(self, cpgql: str) -> dict[str, Any]:
        return self.client.execute_json(cpgql)

    def stop(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None
        if self._proc is not None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=5)
            self._proc = None
        if self._log_file is not None:
            self._log_file.close()
            self._log_file = None

    def __enter__(self) -> JoernSession:
        return self.start()

    def __exit__(self, *_: object) -> None:
        self.stop()
