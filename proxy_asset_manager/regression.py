from __future__ import annotations

import json
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .pagination_fixture_server import create_server
from .services import ProxyAssetService


def run_pagination_import_regression(
    *,
    store_path: Path,
    host: str,
    port: int,
    dataset_path: Path,
    next_config_path: Path,
    page_size_config_path: Path,
    run_dry_run: bool = True,
    run_commit: bool = True,
    max_errors: int = 50,
    reset_store: bool = True,
) -> Dict[str, Any]:
    if not run_dry_run and not run_commit:
        raise ValueError("at least one mode must be enabled (dry-run or commit)")

    dataset_path = dataset_path.resolve()
    next_config_path = next_config_path.resolve()
    page_size_config_path = page_size_config_path.resolve()

    if not dataset_path.exists():
        raise FileNotFoundError(dataset_path)
    if not next_config_path.exists():
        raise FileNotFoundError(next_config_path)
    if not page_size_config_path.exists():
        raise FileNotFoundError(page_size_config_path)

    store_path = store_path.resolve()
    if reset_store and store_path.exists():
        store_path.unlink()

    server = create_server(host=host, port=port, dataset_path=dataset_path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        _wait_fixture_ready(host=host, port=port, timeout_seconds=6.0)

        service = ProxyAssetService(store_path)
        steps: List[Dict[str, Any]] = []

        with tempfile.TemporaryDirectory(prefix="pam-regression-") as tmpdir:
            next_cfg = _rewrite_fixture_config(next_config_path, host=host, port=port, tmpdir=Path(tmpdir))
            page_cfg = _rewrite_fixture_config(page_size_config_path, host=host, port=port, tmpdir=Path(tmpdir))

            cases: List[Tuple[str, Path]] = [
                ("next_page_url", next_cfg),
                ("page_size", page_cfg),
            ]

            for case_name, cfg_path in cases:
                if run_dry_run:
                    steps.append(
                        _run_import_step(
                            service,
                            case=case_name,
                            mode="dry_run",
                            config_path=cfg_path,
                            dry_run=True,
                            max_errors=max_errors,
                        )
                    )
                if run_commit:
                    steps.append(
                        _run_import_step(
                            service,
                            case=case_name,
                            mode="commit",
                            config_path=cfg_path,
                            dry_run=False,
                            max_errors=max_errors,
                        )
                    )

        assertions = _build_assertions(
            service=service,
            run_dry_run=run_dry_run,
            run_commit=run_commit,
            reset_store=reset_store,
        )

        overall_ok = all(item.get("passed") is True for item in assertions)
        assets = service.assets.list_assets()
        jobs = service.batch.list_import_jobs()

        return {
            "status": "ok" if overall_ok else "failed",
            "operation": "pagination_import_regression",
            "fixture": {
                "host": host,
                "port": port,
                "dataset": str(dataset_path),
                "health": f"http://{host}:{port}/health",
            },
            "store": str(store_path),
            "modes": {
                "dry_run": run_dry_run,
                "commit": run_commit,
            },
            "steps": steps,
            "assertions": assertions,
            "final": {
                "assets": len(assets),
                "import_jobs": len(jobs),
                "passed": overall_ok,
            },
        }
    finally:
        server.shutdown()
        server.server_close()


def _run_import_step(
    service: ProxyAssetService,
    *,
    case: str,
    mode: str,
    config_path: Path,
    dry_run: bool,
    max_errors: int,
) -> Dict[str, Any]:
    summary = service.batch.import_external_assets(
        config_path=config_path,
        dry_run=dry_run,
        max_errors=max_errors,
    )
    return {
        "case": case,
        "mode": mode,
        "status": summary.get("status"),
        "import_job_id": summary.get("import_job_id"),
        "overview": summary.get("result_overview"),
    }


def _build_assertions(
    *,
    service: ProxyAssetService,
    run_dry_run: bool,
    run_commit: bool,
    reset_store: bool,
) -> List[Dict[str, Any]]:
    assets = service.assets.list_assets()
    jobs = service.batch.list_import_jobs()

    assertions: List[Dict[str, Any]] = []

    expected_steps = 0
    if run_dry_run:
        expected_steps += 2
    if run_commit:
        expected_steps += 2

    if reset_store:
        assertions.append(
            _assertion(
                name="import_jobs_count",
                passed=len(jobs) == expected_steps,
                expected=expected_steps,
                actual=len(jobs),
            )
        )
    else:
        assertions.append(
            _assertion(
                name="import_jobs_count",
                passed=len(jobs) >= expected_steps,
                expected=f">={expected_steps}",
                actual=len(jobs),
            )
        )

    if run_commit:
        values = {
            f"{item.get('type')}::{item.get('value')}"
            for item in assets
            if isinstance(item, dict)
        }
        required = {
            "domain::next-01.example.internal",
            "proxy_endpoint::127.0.0.1:18081",
            "domain::page-06.example.internal",
            "ip::203.0.113.25",
        }
        missing = sorted(required - values)

        assertions.append(
            _assertion(
                name="asset_count_after_commit",
                passed=len(assets) == 11,
                expected=11,
                actual=len(assets),
            )
        )
        assertions.append(
            _assertion(
                name="required_assets_present",
                passed=len(missing) == 0,
                expected="all required present",
                actual="ok" if not missing else f"missing={missing}",
            )
        )

    return assertions


def _assertion(*, name: str, passed: bool, expected: Any, actual: Any) -> Dict[str, Any]:
    return {
        "name": name,
        "passed": bool(passed),
        "expected": expected,
        "actual": actual,
    }


def _rewrite_fixture_config(config_path: Path, *, host: str, port: int, tmpdir: Path) -> Path:
    with config_path.open("r", encoding="utf-8") as f:
        cfg = json.load(f)

    adapter = cfg.get("adapter") if isinstance(cfg.get("adapter"), dict) else {}
    request = adapter.get("request") if isinstance(adapter.get("request"), dict) else {}
    old_url = str(request.get("url") or "").strip()
    if old_url:
        request["url"] = _replace_url_host_port(old_url, host=host, port=port)

    out = tmpdir / config_path.name
    with out.open("w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    return out


def _replace_url_host_port(url: str, *, host: str, port: int) -> str:
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme or "http"
    host_part = host
    if ":" in host_part and not host_part.startswith("["):
        host_part = f"[{host_part}]"
    netloc = f"{host_part}:{port}"
    return urllib.parse.urlunparse(parsed._replace(scheme=scheme, netloc=netloc))


def _wait_fixture_ready(*, host: str, port: int, timeout_seconds: float) -> None:
    deadline = time.time() + timeout_seconds
    url = f"http://{host}:{port}/health"
    last_error: str = ""

    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as resp:  # nosec B310
                if resp.status == 200:
                    return
        except Exception as exc:  # noqa: BLE001
            last_error = str(exc)
        time.sleep(0.15)

    raise RuntimeError(f"fixture server did not become ready: {url}, last_error={last_error}")


__all__ = ["run_pagination_import_regression"]
