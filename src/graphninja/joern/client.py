"""HTTP client for Joern's CPGQL server (/query-sync) with deterministic JSON parsing."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import httpx

from graphninja.joern.queries import (
    FILE_END_MARKER,
    FILE_START_MARKER,
    JSON_END_MARKER,
    JSON_START_MARKER,
)

_ANSI_ESCAPE_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")


class JoernQueryError(RuntimeError):
    """Raised when a Joern server query fails or returns malformed output."""


def strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences emitted by the Scala REPL."""
    return _ANSI_ESCAPE_RE.sub("", text)


def extract_marked_json(stdout: str) -> dict[str, Any]:
    """Extract JSON payload from either a temp-file marker or inline JSON markers."""
    cleaned = strip_ansi(stdout)

    # Preferred path: Joern wrote lossless UTF-8 JSON to a temp file and returned its path
    f_start = cleaned.find(FILE_START_MARKER)
    f_end = cleaned.find(FILE_END_MARKER, f_start + len(FILE_START_MARKER))
    if f_start != -1 and f_end != -1:
        raw_path = cleaned[f_start + len(FILE_START_MARKER) : f_end].strip()
        tmp_path = Path(raw_path)
        try:
            raw_json = tmp_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise JoernQueryError(
                f"Failed to read Joern output file `{raw_path}`: {exc}"
            ) from exc
        finally:
            tmp_path.unlink(missing_ok=True)
    else:
        start_idx = cleaned.find(JSON_START_MARKER)
        end_idx = cleaned.find(JSON_END_MARKER, start_idx + len(JSON_START_MARKER))
        if start_idx == -1 or end_idx == -1:
            raise JoernQueryError(
                f"Joern output did not contain expected JSON markers. Raw output tail:\n{cleaned[-1200:]}"
            )
        raw_json = cleaned[start_idx + len(JSON_START_MARKER) : end_idx].strip()

    try:
        parsed = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise JoernQueryError(f"Failed to parse Joern JSON output: {exc}") from exc
    if not isinstance(parsed, dict):
        raise JoernQueryError(
            f"Expected JSON object from Joern query, got {type(parsed).__name__}"
        )
    return parsed


class JoernHTTPClient:
    """Synchronous HTTP client talking to `joern --server` at `/query-sync`."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8080,
        timeout_s: float = 90.0,
        auth: tuple[str, str] | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.base_url = f"http://{host}:{port}"
        self._client = httpx.Client(
            base_url=self.base_url,
            timeout=timeout_s,
            auth=auth,
            transport=transport,
            trust_env=False,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> JoernHTTPClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def ping(self) -> bool:
        """Return True if the Joern server accepts a trivial Scala expression."""
        try:
            resp = self._client.post(
                "/query-sync", json={"query": "1 + 1"}, timeout=15.0
            )
            if resp.status_code != 200:
                return False
            data = resp.json()
            return str(data.get("success", "")).lower() == "true"
        except httpx.HTTPError, ValueError:
            return False

    def execute_raw(self, query: str) -> str:
        """Execute a CPGQL query and return cleaned stdout."""
        try:
            resp = self._client.post("/query-sync", json={"query": query})
            resp.raise_for_status()
        except httpx.HTTPError as exc:
            raise JoernQueryError(
                f"HTTP error communicating with Joern server: {exc}"
            ) from exc

        payload = resp.json()
        if str(payload.get("success", "")).lower() != "true":
            stderr = strip_ansi(str(payload.get("stderr", "")))
            stdout = strip_ansi(str(payload.get("stdout", "")))
            raise JoernQueryError(f"Joern query failed: {stderr or stdout}")

        return strip_ansi(str(payload.get("stdout", "")))

    def execute_json(self, query: str) -> dict[str, Any]:
        """Execute a marker-wrapped CPGQL query and parse its JSON response."""
        stdout = self.execute_raw(query)
        return extract_marked_json(stdout)
