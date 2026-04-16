from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path
from typing import Any, Dict, List, Optional

from .regression import run_pagination_import_regression
from .services import ProxyAssetService
from .store import utc_now_iso

SUITE_CLI = "cli"
SUITE_IMPORTER = "importer_pagination"
SUITE_STORE_DISCOVERY = "store_rules_discovery"

ALL_SUITES = [SUITE_CLI, SUITE_IMPORTER, SUITE_STORE_DISCOVERY]
DEFAULT_SUITES_BY_LEVEL = {
    "smoke": [SUITE_CLI, SUITE_IMPORTER, SUITE_STORE_DISCOVERY],
    "full": [SUITE_CLI, SUITE_IMPORTER, SUITE_STORE_DISCOVERY],
}


def run_self_tests(
    *,
    base_store_path: Path,
    level: str = "smoke",
    include_suites: Optional[List[str]] = None,
    max_errors: int = 50,
    regression_host: str = "127.0.0.1",
    regression_port: int = 18080,
    regression_dataset_path: Optional[Path] = None,
    regression_next_config_path: Optional[Path] = None,
    regression_page_size_config_path: Optional[Path] = None,
    shared_store: bool = False,
    fail_fast: bool = False,
) -> Dict[str, Any]:
    level = str(level or "smoke").strip().lower()
    if level not in DEFAULT_SUITES_BY_LEVEL:
        raise ValueError(f"unsupported level: {level}, expected one of {sorted(DEFAULT_SUITES_BY_LEVEL)}")

    selected = _resolve_selected_suites(level=level, include_suites=include_suites)
    started = time.time()
    started_at = utc_now_iso()

    with tempfile.TemporaryDirectory(prefix="pam-self-test-") as temp_dir:
        temp_root = Path(temp_dir)
        run_store = base_store_path.resolve() if shared_store else (temp_root / "self-test-store.json")

        suites: List[Dict[str, Any]] = []
        for name in selected:
            suite_started = time.time()
            try:
                if name == SUITE_CLI:
                    result = _suite_cli(run_store)
                elif name == SUITE_IMPORTER:
                    result = _suite_importer_pagination(
                        run_store,
                        level=level,
                        host=regression_host,
                        port=regression_port,
                        dataset_path=regression_dataset_path,
                        next_config_path=regression_next_config_path,
                        page_size_config_path=regression_page_size_config_path,
                        max_errors=max_errors,
                        reset_store=not shared_store,
                    )
                elif name == SUITE_STORE_DISCOVERY:
                    result = _suite_store_rules_discovery(run_store)
                else:
                    raise ValueError(f"unknown self-test suite: {name}")

                result["duration_ms"] = int((time.time() - suite_started) * 1000)
                suites.append(result)
                if fail_fast and result.get("status") != "passed":
                    break
            except Exception as exc:  # noqa: BLE001
                suites.append(
                    {
                        "suite": name,
                        "status": "failed",
                        "duration_ms": int((time.time() - suite_started) * 1000),
                        "error": str(exc),
                        "traceback": traceback.format_exc(),
                        "checks": [],
                    }
                )
                if fail_fast:
                    break

        passed = len([x for x in suites if x.get("status") == "passed"])
        failed = len([x for x in suites if x.get("status") != "passed"])

        return {
            "status": "ok" if failed == 0 else "failed",
            "operation": "self_test",
            "level": level,
            "started_at": started_at,
            "finished_at": utc_now_iso(),
            "duration_ms": int((time.time() - started) * 1000),
            "store_mode": "shared" if shared_store else "isolated",
            "store_path": str(run_store),
            "selected_suites": selected,
            "summary": {
                "total": len(suites),
                "passed": passed,
                "failed": failed,
            },
            "suites": suites,
        }


def _resolve_selected_suites(*, level: str, include_suites: Optional[List[str]]) -> List[str]:
    if not include_suites:
        return list(DEFAULT_SUITES_BY_LEVEL[level])

    normalized: List[str] = []
    for name in include_suites:
        item = str(name or "").strip().lower()
        if not item:
            continue
        if item not in ALL_SUITES:
            raise ValueError(f"unsupported suite: {item}, expected one of {ALL_SUITES}")
        if item not in normalized:
            normalized.append(item)

    if not normalized:
        raise ValueError("empty suite selection")
    return normalized


def _suite_cli(store_path: Path) -> Dict[str, Any]:
    checks: List[Dict[str, Any]] = []

    help_run = _run_cli(["--help"])
    checks.append(
        _check(
            "cli_help_exit_code",
            passed=help_run["returncode"] == 0,
            expected=0,
            actual=help_run["returncode"],
        )
    )
    checks.append(
        _check(
            "cli_help_contains_prog",
            passed="Proxy Asset Manager" in help_run["stdout"],
            expected="stdout contains 'Proxy Asset Manager'",
            actual="matched" if "Proxy Asset Manager" in help_run["stdout"] else "not_found",
        )
    )

    list_run = _run_cli(["--store", str(store_path), "asset", "list"])
    list_json = _safe_json_loads(list_run["stdout"])
    checks.append(
        _check(
            "asset_list_exit_code",
            passed=list_run["returncode"] == 0,
            expected=0,
            actual=list_run["returncode"],
        )
    )
    checks.append(
        _check(
            "asset_list_json_shape",
            passed=isinstance(list_json, dict) and "count" in list_json and "assets" in list_json,
            expected="JSON with count/assets",
            actual="ok" if isinstance(list_json, dict) else "invalid_json",
        )
    )

    return _suite_result(SUITE_CLI, checks, extra={"commands": ["pam --help", "pam asset list"]})


def _suite_importer_pagination(
    store_path: Path,
    *,
    level: str,
    host: str,
    port: int,
    dataset_path: Optional[Path],
    next_config_path: Optional[Path],
    page_size_config_path: Optional[Path],
    max_errors: int,
    reset_store: bool,
) -> Dict[str, Any]:
    root = Path(__file__).resolve().parents[1]
    dataset = (dataset_path or (root / "examples" / "pagination_fixture_data.json")).resolve()
    next_cfg = (next_config_path or (root / "examples" / "importer_http_json_next_page_fixture.sample.json")).resolve()
    page_cfg = (page_size_config_path or (root / "examples" / "importer_http_json_page_size_fixture.sample.json")).resolve()

    run_commit = level == "full"
    regression = run_pagination_import_regression(
        store_path=store_path,
        host=host,
        port=port,
        dataset_path=dataset,
        next_config_path=next_cfg,
        page_size_config_path=page_cfg,
        run_dry_run=True,
        run_commit=run_commit,
        max_errors=max_errors,
        reset_store=reset_store,
    )

    checks: List[Dict[str, Any]] = []
    checks.append(
        _check(
            "regression_command_status",
            passed=regression.get("status") == "ok",
            expected="ok",
            actual=regression.get("status"),
        )
    )
    checks.append(
        _check(
            "regression_steps_present",
            passed=isinstance(regression.get("steps"), list) and len(regression.get("steps", [])) >= 2,
            expected=">=2",
            actual=len(regression.get("steps", [])) if isinstance(regression.get("steps"), list) else 0,
        )
    )

    failed_asserts = [
        a.get("name")
        for a in regression.get("assertions", [])
        if isinstance(a, dict) and not a.get("passed")
    ]
    checks.append(
        _check(
            "regression_assertions",
            passed=len(failed_asserts) == 0,
            expected="all passed",
            actual="ok" if not failed_asserts else failed_asserts,
        )
    )

    return _suite_result(
        SUITE_IMPORTER,
        checks,
        extra={
            "mode": "dry_run+commit" if run_commit else "dry_run_only",
            "final": regression.get("final"),
            "assertions": regression.get("assertions"),
        },
    )


def _suite_store_rules_discovery(store_path: Path) -> Dict[str, Any]:
    checks: List[Dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="pam-self-test-rules-") as rules_tmp:
        service = ProxyAssetService(store_path)

        service.store.add_asset(
            {
                "type": "ip",
                "value": "198.51.100.10",
                "owner": "self-test",
                "notes": "seed ip for discovery chain",
                "checked_at": utc_now_iso(),
            }
        )
        service.store.add_asset(
            {
                "type": "domain",
                "value": "edge-selftest.example.com",
                "owner": "self-test",
                "notes": "seed domain for reconciliation",
                "checked_at": utc_now_iso(),
            }
        )
        service.store.add_asset(
            {
                "type": "proxy_endpoint",
                "value": "127.0.0.1:8443",
                "host": "127.0.0.1",
                "port": 8443,
                "owner": "self-test",
                "notes": "seed proxy endpoint for reconciliation feedback",
                "default_target_host": "edge-selftest.example.com",
                "default_target_port": 443,
                "checked_at": utc_now_iso(),
            }
        )

        service.store.add_probe(
            {
                "kind": "ptr",
                "status": "ok",
                "target": {"type": "ip", "value": "198.51.100.10"},
                "hostname": "edge-selftest.example.com",
                "aliases": ["cdn-selftest.example.com"],
                "checked_at": utc_now_iso(),
            }
        )
        service.store.add_probe(
            {
                "kind": "http",
                "status": "ok",
                "target": {"type": "ip", "value": "198.51.100.10"},
                "scheme": "https",
                "port": 443,
                "http_status": 200,
                "title": "edge-selftest.example.com portal",
                "server_header": "selftest-gateway",
                "response_headers": {"location": "https://edge-selftest.example.com/login"},
                "checked_at": utc_now_iso(),
            }
        )

        rules_path = Path(rules_tmp) / "rules.json"
        rules_payload = {
            "whitelist": {"domains": ["edge-selftest.example.com"]},
            "prefer": {"root_domains": ["example.com"], "bonus": 0.2},
        }
        rules_path.write_text(json.dumps(rules_payload, ensure_ascii=False, indent=2), encoding="utf-8")

        merged_rules = service.discovery.save_discovery_rules(rules_path)
        checks.append(
            _check(
                "rules_set",
                passed=isinstance(merged_rules, dict) and bool(merged_rules),
                expected="non-empty merged rules",
                actual="ok" if isinstance(merged_rules, dict) else "invalid",
            )
        )

        history = service.discovery.get_discovery_rule_history(limit=5)
        checks.append(
            _check(
                "rules_history_written",
                passed=isinstance(history, list) and len(history) >= 1,
                expected=">=1",
                actual=len(history) if isinstance(history, list) else 0,
            )
        )

        rollback_version = None
        if isinstance(history, list) and history:
            candidate = history[-1]
            if isinstance(candidate, dict):
                rollback_version = candidate.get("version")
        rollback = service.discovery.rollback_discovery_rules(int(rollback_version or 1))
        checks.append(
            _check(
                "rules_rollback",
                passed=isinstance(rollback, dict) and bool(rollback.get("new_active_version")),
                expected="new_active_version present",
                actual="ok" if isinstance(rollback, dict) else "invalid",
            )
        )

        discovery = service.discovery.generate_for_ip("198.51.100.10", label="self-test", explain_limit=5)
        summary = discovery.get("summary") if isinstance(discovery, dict) else {}
        checks.append(
            _check(
                "discovery_generate_ok",
                passed=discovery.get("status") == "ok",
                expected="ok",
                actual=discovery.get("status"),
            )
        )
        checks.append(
            _check(
                "discovery_candidate_exists",
                passed=int(summary.get("candidate_count_before_filter", 0)) >= 1,
                expected=">=1",
                actual=summary.get("candidate_count_before_filter", 0),
            )
        )

        explains = service.discovery.list_discovery_explain(ip="198.51.100.10", only_kept=True, max_candidates=5)
        checks.append(
            _check(
                "discovery_explain_available",
                passed=isinstance(explains, list) and len(explains) >= 1,
                expected=">=1",
                actual=len(explains) if isinstance(explains, list) else 0,
            )
        )

        reconciliation = service.discovery.reconcile_candidates_for_ip("198.51.100.10", label="self-test")
        recon_summary = reconciliation.get("summary") if isinstance(reconciliation, dict) else {}
        checks.append(
            _check(
                "reconciliation_generate_ok",
                passed=reconciliation.get("status") == "ok",
                expected="ok",
                actual=reconciliation.get("status"),
            )
        )
        checks.append(
            _check(
                "reconciliation_summary_shape",
                passed=isinstance(recon_summary, dict)
                and all(k in recon_summary for k in ("confirmed", "high_suspect", "manual_review", "human", "pending_human_review")),
                expected="summary has auto+human review fields",
                actual=sorted(recon_summary.keys()) if isinstance(recon_summary, dict) else "invalid",
            )
        )
        checks.append(
            _check(
                "reconciliation_confirmed_exists",
                passed=int(recon_summary.get("confirmed", 0)) >= 1,
                expected=">=1",
                actual=recon_summary.get("confirmed", 0),
            )
        )

        reviewed = service.discovery.apply_reconciliation_human_status(
            ip="198.51.100.10",
            candidate="edge-selftest.example.com",
            human_status="confirmed",
            reason="self-test manual confirm",
            source="self-test",
            actor="self-test-suite",
        )
        reviewed_item = reviewed.get("item") if isinstance(reviewed, dict) else {}
        reviewed_summary = reviewed.get("summary") if isinstance(reviewed, dict) else {}
        checks.append(
            _check(
                "reconciliation_human_review_update",
                passed=isinstance(reviewed_item, dict)
                and reviewed_item.get("human_status") == "confirmed"
                and isinstance(reviewed_item.get("human_review"), dict)
                and reviewed_item.get("human_review", {}).get("reason") == "self-test manual confirm",
                expected="human_status=confirmed with review reason",
                actual={
                    "human_status": reviewed_item.get("human_status") if isinstance(reviewed_item, dict) else None,
                    "reason": (
                        reviewed_item.get("human_review", {}).get("reason")
                        if isinstance(reviewed_item, dict) and isinstance(reviewed_item.get("human_review"), dict)
                        else None
                    ),
                },
            )
        )
        checks.append(
            _check(
                "reconciliation_human_summary_updated",
                passed=isinstance(reviewed_summary, dict)
                and int((reviewed_summary.get("human") or {}).get("confirmed", 0)) >= 1,
                expected="human.confirmed >= 1",
                actual=(reviewed_summary.get("human") if isinstance(reviewed_summary, dict) else None),
            )
        )

        pending_items = service.discovery.list_pending_reconciliation_items(ip="198.51.100.10")
        checks.append(
            _check(
                "reconciliation_pending_list_available",
                passed=isinstance(pending_items, list),
                expected="list",
                actual=type(pending_items).__name__,
            )
        )

        feedback_applied = service.discovery.apply_reconciliation_feedback(
            ip="198.51.100.10",
            candidate="edge-selftest.example.com",
            reason="self-test feedback apply",
            source="self-test",
            actor="self-test-suite",
        )
        feedback_payload = feedback_applied.get("feedback") if isinstance(feedback_applied, dict) else {}
        feedback_actions = feedback_payload.get("actions") if isinstance(feedback_payload, dict) else []
        checks.append(
            _check(
                "reconciliation_feedback_apply_ok",
                passed=feedback_applied.get("status") == "ok"
                and feedback_applied.get("operation") == "reconciliation_feedback_apply",
                expected="status=ok and operation=reconciliation_feedback_apply",
                actual={
                    "status": feedback_applied.get("status") if isinstance(feedback_applied, dict) else None,
                    "operation": feedback_applied.get("operation") if isinstance(feedback_applied, dict) else None,
                },
            )
        )
        checks.append(
            _check(
                "reconciliation_feedback_action_recorded",
                passed=isinstance(feedback_actions, list) and len(feedback_actions) >= 1,
                expected=">=1 action",
                actual=len(feedback_actions) if isinstance(feedback_actions, list) else 0,
            )
        )

        feedback_rows = service.discovery.list_reconciliation_feedbacks(ip="198.51.100.10")
        checks.append(
            _check(
                "reconciliation_feedback_list_available",
                passed=isinstance(feedback_rows, list) and len(feedback_rows) >= 1,
                expected=">=1",
                actual=len(feedback_rows) if isinstance(feedback_rows, list) else 0,
            )
        )

        relation_count_before = len(service.store.list_asset_relations())
        service.discovery.apply_reconciliation_feedback(
            ip="198.51.100.10",
            candidate="edge-selftest.example.com",
            reason="self-test feedback apply second",
            source="self-test",
            actor="self-test-suite",
        )
        relations_after = service.store.list_asset_relations()
        relation_count_after = len(relations_after)
        relation_keys = [
            str(x.get("relation_key") or "")
            for x in relations_after
            if isinstance(x, dict)
        ]
        checks.append(
            _check(
                "reconciliation_feedback_idempotent_relations",
                passed=relation_count_after == relation_count_before and len(relation_keys) == len(set(relation_keys)),
                expected="relation count stable and no duplicate relation_key",
                actual={
                    "before": relation_count_before,
                    "after": relation_count_after,
                    "unique": len(set(relation_keys)),
                    "all": len(relation_keys),
                },
            )
        )

        analyze_ip_only = service.analysis.inspect_target(
            ip="198.51.100.10",
            label="self-test-analyze-ip-only",
            run_reconcile=False,
            save=True,
        )
        checks.append(
            _check(
                "analyze_target_ip_only_ok",
                passed=isinstance(analyze_ip_only, dict)
                and analyze_ip_only.get("status") in {"success", "partial"}
                and isinstance(analyze_ip_only.get("input"), dict)
                and analyze_ip_only.get("input", {}).get("ip") == "198.51.100.10"
                and analyze_ip_only.get("input", {}).get("domain") is None,
                expected="status in success/partial and input.domain is None",
                actual={
                    "status": analyze_ip_only.get("status") if isinstance(analyze_ip_only, dict) else None,
                    "input": analyze_ip_only.get("input") if isinstance(analyze_ip_only, dict) else None,
                },
            )
        )

        analyze_with_domain = service.analysis.inspect_target(
            ip="198.51.100.10",
            domain="edge-selftest.example.com",
            label="self-test-analyze-with-domain",
            run_reconcile=False,
            save=False,
            timeout_dns=2.0,
            timeout_http=2.0,
        )
        checks.append(
            _check(
                "analyze_target_domain_optional_ok",
                passed=isinstance(analyze_with_domain, dict)
                and analyze_with_domain.get("status") in {"success", "partial"}
                and isinstance(analyze_with_domain.get("input"), dict)
                and analyze_with_domain.get("input", {}).get("domain") == "edge-selftest.example.com"
                and isinstance(analyze_with_domain.get("domain_probe"), dict),
                expected="status in success/partial and input.domain normalized",
                actual={
                    "status": analyze_with_domain.get("status") if isinstance(analyze_with_domain, dict) else None,
                    "input": analyze_with_domain.get("input") if isinstance(analyze_with_domain, dict) else None,
                },
            )
        )

        analyze_history = service.analysis.list_analyses(ip="198.51.100.10")
        checks.append(
            _check(
                "analyze_list_available",
                passed=isinstance(analyze_history, list) and len(analyze_history) >= 1,
                expected=">=1",
                actual=len(analyze_history) if isinstance(analyze_history, list) else 0,
            )
        )

    return _suite_result(
        SUITE_STORE_DISCOVERY,
        checks,
        extra={
            "target_ip": "198.51.100.10",
        },
    )


def _run_cli(args: List[str]) -> Dict[str, Any]:
    cmd = [sys.executable, "-m", "proxy_asset_manager.cli", *args]
    proc = subprocess.run(cmd, check=False, capture_output=True, text=True)
    return {
        "command": cmd,
        "returncode": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
    }


def _safe_json_loads(text: str) -> Any:
    try:
        return json.loads(text)
    except Exception:  # noqa: BLE001
        return None


def _check(name: str, *, passed: bool, expected: Any, actual: Any) -> Dict[str, Any]:
    return {
        "name": name,
        "passed": bool(passed),
        "expected": expected,
        "actual": actual,
    }


def _suite_result(name: str, checks: List[Dict[str, Any]], *, extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    failed = [c.get("name") for c in checks if not c.get("passed")]
    result = {
        "suite": name,
        "status": "passed" if not failed else "failed",
        "checks": checks,
    }
    if failed:
        result["failed_checks"] = failed
    if extra:
        result.update(extra)
    return result


__all__ = ["run_self_tests", "ALL_SUITES", "DEFAULT_SUITES_BY_LEVEL"]
