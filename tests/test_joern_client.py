"""Tests for Joern HTTP client and REPL stdout JSON parsing."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from graphninja.joern.client import (
    JoernHTTPClient,
    JoernQueryError,
    extract_marked_json,
)
from graphninja.joern.queries import (
    FILE_END_MARKER,
    FILE_START_MARKER,
    JSON_END_MARKER,
    JSON_START_MARKER,
)


def test_extract_marked_json_strips_ansi_codes() -> None:
    stdout = (
        "\x1b[32mval res0: Unit = ()\x1b[0m\n"
        f"{JSON_START_MARKER}\n"
        '{"slices": [{"slice_id": "slice-1"}]}\n'
        f"{JSON_END_MARKER}\n"
    )
    parsed = extract_marked_json(stdout)
    assert parsed == {"slices": [{"slice_id": "slice-1"}]}


def test_extract_marked_json_raises_when_markers_missing() -> None:
    with pytest.raises(JoernQueryError):
        extract_marked_json("val res0: Int = 2")


def test_http_client_execute_json_with_mock_transport() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/query-sync"
        body = json.loads(request.content.decode())
        assert "query" in body
        return httpx.Response(
            200,
            json={
                "success": True,
                "stdout": f'{JSON_START_MARKER}\n{{"matches": 1}}\n{JSON_END_MARKER}',
                "stderr": "",
            },
        )

    transport = httpx.MockTransport(handler)
    with JoernHTTPClient(transport=transport) as client:
        assert client.execute_json("println(1)") == {"matches": 1}


def test_http_client_sends_basic_auth_header() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("authorization", "").startswith("Basic ")
        return httpx.Response(
            200, json={"success": True, "stdout": "val res0: Int = 2", "stderr": ""}
        )

    transport = httpx.MockTransport(handler)
    with JoernHTTPClient(
        auth=("graphninja", "secret-token"), transport=transport
    ) as client:
        assert client.ping() is True


def test_extract_marked_json_reads_and_cleans_temp_file(tmp_path: Path) -> None:
    payload_file = tmp_path / "joern_out.json"
    payload_file.write_text('{"slices": [{"slice_id": "slice-9"}]}', encoding="utf-8")
    stdout = f'val res1: String = "{FILE_START_MARKER}{payload_file}{FILE_END_MARKER}"'
    parsed = extract_marked_json(stdout)
    assert parsed == {"slices": [{"slice_id": "slice-9"}]}
    assert not payload_file.exists()
