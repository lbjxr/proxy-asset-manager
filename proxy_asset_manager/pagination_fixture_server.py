from __future__ import annotations

import argparse
import json
import urllib.parse
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Tuple


DEFAULT_DATASET = {
    "next_page_url": {
        "page_size": 2,
        "items": [
            {"asset_type": "domain", "value": "next-01.example.internal", "notes": "fixture-next-1"},
            {"asset_type": "ip", "value": "198.51.100.11", "sni": "next-01.example.internal", "notes": "fixture-next-2"},
            {"asset_type": "domain", "value": "next-03.example.internal", "notes": "fixture-next-3"},
            {
                "asset_type": "proxy_endpoint",
                "value": "127.0.0.1:18081",
                "target_host": "next-01.example.internal",
                "target_port": 443,
                "notes": "fixture-next-4",
            },
            {"asset_type": "ip", "value": "198.51.100.14", "sni": "next-03.example.internal", "notes": "fixture-next-5"},
        ],
    },
    "page_size": {
        "default_size": 2,
        "items": [
            {"asset_type": "domain", "value": "page-01.example.internal", "notes": "fixture-page-1"},
            {"asset_type": "ip", "value": "203.0.113.21", "sni": "page-01.example.internal", "notes": "fixture-page-2"},
            {"asset_type": "domain", "value": "page-03.example.internal", "notes": "fixture-page-3"},
            {
                "asset_type": "proxy_endpoint",
                "value": "127.0.0.1:18082",
                "target_host": "page-03.example.internal",
                "target_port": 443,
                "notes": "fixture-page-4",
            },
            {"asset_type": "ip", "value": "203.0.113.25", "sni": "page-03.example.internal", "notes": "fixture-page-5"},
            {"asset_type": "domain", "value": "page-06.example.internal", "notes": "fixture-page-6"},
        ],
    },
}


@dataclass
class PaginationFixture:
    dataset: Dict[str, Any]

    @classmethod
    def from_path(cls, path: Path) -> "PaginationFixture":
        with path.open("r", encoding="utf-8") as f:
            payload = json.load(f)
        if not isinstance(payload, dict):
            raise ValueError("fixture dataset must be a JSON object")
        return cls(dataset=payload)

    def next_page_response(self, *, page: int, base_url: str) -> Dict[str, Any]:
        block = self.dataset.get("next_page_url") if isinstance(self.dataset.get("next_page_url"), dict) else {}
        items = block.get("items") if isinstance(block.get("items"), list) else []
        page_size = int(block.get("page_size") or 2)
        if page_size < 1:
            page_size = 1

        page_items, has_more = _slice_page(items, page, page_size)
        next_url = None
        if has_more:
            next_page = page + 1
            next_url = f"{base_url}/fixtures/next?page={next_page}"

        return {
            "status": "ok",
            "mode": "next_page_url",
            "data": {
                "items": page_items,
            },
            "paging": {
                "page": page,
                "page_size": page_size,
                "next_page_url": next_url,
                "total": len(items),
            },
        }

    def page_size_response(self, *, page: int, size: int) -> Dict[str, Any]:
        block = self.dataset.get("page_size") if isinstance(self.dataset.get("page_size"), dict) else {}
        items = block.get("items") if isinstance(block.get("items"), list) else []

        if size < 1:
            size = int(block.get("default_size") or 2)
        if size < 1:
            size = 1

        page_items, has_more = _slice_page(items, page, size)

        return {
            "status": "ok",
            "mode": "page_size",
            "data": {
                "items": page_items,
            },
            "pagination": {
                "page": page,
                "size": size,
                "has_more": has_more,
                "total": len(items),
            },
        }


def _slice_page(items: List[Any], page: int, size: int) -> Tuple[List[Any], bool]:
    if page < 1:
        page = 1
    start = (page - 1) * size
    end = start + size
    chunk = items[start:end]
    has_more = end < len(items)
    return list(chunk), has_more


def _build_handler(fixture: PaginationFixture):
    class Handler(BaseHTTPRequestHandler):
        server_version = "PAMFixtureServer/0.12"

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            query = urllib.parse.parse_qs(parsed.query)

            if parsed.path == "/health":
                self._json_response({"status": "ok"})
                return

            if parsed.path == "/fixtures/next":
                page = _read_int(query, "page", 1)
                base_url = f"http://{self.server.server_address[0]}:{self.server.server_address[1]}"
                payload = fixture.next_page_response(page=page, base_url=base_url)
                self._json_response(payload)
                return

            if parsed.path == "/fixtures/page-size":
                page = _read_int(query, "page", 1)
                size = _read_int(query, "size", 2)
                payload = fixture.page_size_response(page=page, size=size)
                self._json_response(payload)
                return

            self._json_response(
                {
                    "status": "not_found",
                    "path": parsed.path,
                    "available": ["/health", "/fixtures/next", "/fixtures/page-size"],
                },
                status=HTTPStatus.NOT_FOUND,
            )

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
            return

        def _json_response(self, payload: Dict[str, Any], status: HTTPStatus = HTTPStatus.OK) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status.value)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def _read_int(query: Dict[str, List[str]], key: str, default: int) -> int:
    raw = query.get(key, [str(default)])[0]
    try:
        return int(raw)
    except ValueError:
        return default


def create_server(*, host: str, port: int, dataset_path: Path) -> ThreadingHTTPServer:
    fixture = PaginationFixture.from_path(dataset_path)
    handler = _build_handler(fixture)
    return ThreadingHTTPServer((host, port), handler)


def run_server(*, host: str, port: int, dataset_path: Path) -> None:
    server = create_server(host=host, port=port, dataset_path=dataset_path)
    print(
        json.dumps(
            {
                "status": "running",
                "service": "pagination_fixture_server",
                "host": host,
                "port": port,
                "dataset": str(dataset_path.resolve()),
                "endpoints": ["/health", "/fixtures/next", "/fixtures/page-size"],
            },
            ensure_ascii=False,
        )
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Local pagination fixture HTTP server for importer regression")
    parser.add_argument("--host", default="127.0.0.1", help="listen host, default 127.0.0.1")
    parser.add_argument("--port", type=int, default=18080, help="listen port, default 18080")
    parser.add_argument(
        "--dataset",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "examples" / "pagination_fixture_data.json",
        help="fixture dataset JSON path",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    run_server(host=args.host, port=args.port, dataset_path=args.dataset)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
