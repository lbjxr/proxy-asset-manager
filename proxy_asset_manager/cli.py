from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from .pagination_fixture_server import run_server as run_pagination_fixture_server
from .regression import run_pagination_import_regression
from .self_test import ALL_SUITES, DEFAULT_SUITES_BY_LEVEL, run_self_tests
from .services import ProxyAssetService


def default_store_path() -> Path:
    return Path(__file__).resolve().parents[1] / "data" / "assets.json"


def _print_json(data: Dict[str, Any]) -> None:
    print(json.dumps(data, ensure_ascii=False, indent=2, default=str))


def _parse_kinds(value: Optional[str], *, default: List[str]) -> List[str]:
    if not value:
        return default
    parts = [p.strip() for p in value.split(",") if p.strip()]
    return parts or default


def cmd_check_domain(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    result = service.tls.check_domain(args.domain, args.port)
    _print_json(result)
    return 0


def cmd_inspect_ip(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    result = service.tls.inspect_ip(args.ip, args.port, args.sni)
    _print_json(result)
    return 0


def cmd_asset_add_domain(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    saved = service.assets.add_domain_asset(
        domain=args.domain,
        port=args.port,
        owner=args.owner,
        notes=args.notes,
    )
    _print_json({"status": "ok", "saved": saved})
    return 0


def cmd_asset_add_ip(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    saved = service.assets.add_ip_asset(
        ip=args.ip,
        port=args.port,
        sni=args.sni,
        owner=args.owner,
        notes=args.notes,
    )
    _print_json({"status": "ok", "saved": saved})
    return 0


def cmd_asset_add_proxy_endpoint(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    saved = service.assets.add_proxy_endpoint_asset(
        endpoint=args.endpoint,
        owner=args.owner,
        notes=args.notes,
        default_target_host=args.default_target_host,
        default_target_port=args.default_target_port,
    )
    _print_json({"status": "ok", "saved": saved})
    return 0


def cmd_asset_list(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    assets = service.assets.list_assets()
    _print_json({"count": len(assets), "assets": assets})
    return 0


def cmd_asset_enrich_asn(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    result = service.asn.enrich_ip_assets(
        source_name=args.source,
        provider=args.provider,
        only_missing=not args.force,
    )
    _print_json(result)
    return 0


def cmd_asn_lookup_ip(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    result = service.asn.query_ip(
        args.ip,
        source_name=args.source,
        provider=args.provider,
    )
    _print_json(result)
    return 0


def cmd_import_asn_csv(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    source = service.asn.register_source(
        path=args.path,
        name=args.name,
        kind="csv",
    )
    _print_json({"status": "ok", "source": source})
    return 0


def cmd_import_asn_mmdb(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    source = service.asn.register_source(
        path=args.path,
        name=args.name,
        kind="mmdb",
    )
    _print_json({"status": "ok", "source": source})
    return 0


def cmd_import_asn_maxmind(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    source = service.asn.register_maxmind_web_source(name=args.name)
    _print_json({"status": "ok", "source": source})
    return 0


def cmd_import_asn_list(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    sources = service.asn.list_sources()
    _print_json({"count": len(sources), "sources": sources})
    return 0


def cmd_import_passive_local_clue(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    source = service.passive.register_local_clue_source(path=args.path, name=args.name)
    _print_json({"status": "ok", "source": source})
    return 0


def cmd_import_passive_ct_log(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    source = service.passive.register_ct_log_source(
        name=args.name,
        provider=args.provider,
        timeout_seconds=args.timeout,
        max_results=args.max_results,
        wildcard_query=not args.no_wildcard,
    )
    _print_json({"status": "ok", "source": source})
    return 0


def cmd_import_passive_list(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    sources = service.passive.list_sources()
    _print_json({"count": len(sources), "sources": sources})
    return 0


def cmd_discover_passive_enrich_ip(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    seed_domains = _parse_kinds(args.seed_domains, default=[])
    result = service.passive.enrich_ip(args.ip, source_name=args.source, seed_domains=seed_domains)
    _print_json(result)
    return 0


def cmd_analyze_target(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    seed_domains = _parse_kinds(args.seed_domains, default=[])
    result = service.analysis.inspect_target(
        ip=args.ip,
        domain=args.domain,
        label=args.label,
        source_name=args.source,
        provider=args.provider,
        rules_path=args.rules,
        explain_limit=args.explain_limit,
        seed_domains=seed_domains,
        run_reconcile=not args.no_reconcile,
        save=not args.no_save,
        timeout_dns=args.timeout_dns,
        timeout_http=args.timeout_http,
        timeout_tls=args.timeout_tls,
        port_tls=args.tls_port,
        http_path=args.http_path,
    )
    _print_json(result)
    return 0


def cmd_analyze_list(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    rows = service.analysis.list_analyses(ip=args.ip, domain=args.domain)
    _print_json({
        "status": "ok",
        "schema_version": service.analysis.SCHEMA_VERSION,
        "count": len(rows),
        "analyses": rows,
    })
    return 0


def cmd_analyze_schema(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    schema = service.analysis.contract_schema()
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("w", encoding="utf-8") as f:
            if args.compact:
                json.dump(schema, f, ensure_ascii=False, separators=(",", ":"), default=str)
                f.write("\n")
            else:
                json.dump(schema, f, ensure_ascii=False, indent=2, default=str)
                f.write("\n")
    _print_json(schema)
    return 0


def cmd_import_assets_external(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    summary = service.batch.import_external_assets(
        config_path=args.config,
        dry_run=args.dry_run,
        max_errors=args.max_errors,
    )
    _print_json(summary)
    return 0


def cmd_probe_dns(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    result = service.probes.dns(domain=args.domain, timeout=args.timeout, save=not args.no_save)
    _print_json(result)
    return 0


def cmd_probe_ptr(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    result = service.probes.ptr(ip=args.ip, timeout=args.timeout, save=not args.no_save)
    _print_json(result)
    return 0


def cmd_probe_http(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    result = service.probes.http(
        host=args.host,
        port=args.port,
        path=args.path,
        https=args.https,
        host_header=args.host_header,
        timeout=args.timeout,
        save=not args.no_save,
    )
    _print_json(result)
    return 0


def cmd_probe_https_proxy(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    result = service.probes.https_proxy(
        proxy_host=args.proxy_host,
        proxy_port=args.proxy_port,
        target_host=args.target_host,
        target_port=args.target_port,
        timeout=args.timeout,
        check_exit_ip=not args.no_exit_ip,
        exit_ip_url=args.exit_ip_url,
        save=not args.no_save,
    )
    _print_json(result)
    return 0


def cmd_probe_list(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    probes = service.probes.list_results()
    _print_json({"count": len(probes), "probes": probes})
    return 0


def cmd_discover_generate_ip(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    seed_domains = _parse_kinds(args.seed_domains, default=[])
    result = service.discovery.generate_for_ip(
        args.ip,
        source_name=args.source,
        provider=args.provider,
        label=args.label,
        rules_path=args.rules,
        explain_limit=args.explain_limit,
        seed_domains=seed_domains,
    )
    _print_json(result)
    return 0


def cmd_discover_list(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    items = service.discovery.list_discoveries(ip=args.ip)
    if args.only_kept:
        normalized = []
        for item in items:
            copied = dict(item)
            candidates = copied.get("candidates") if isinstance(copied.get("candidates"), list) else []
            copied["candidates"] = [c for c in candidates if isinstance(c, dict) and c.get("status") == "kept"]
            normalized.append(copied)
        items = normalized
    _print_json({"count": len(items), "discoveries": items})
    return 0


def cmd_discover_rules_set(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    rules = service.discovery.save_discovery_rules(args.path)
    _print_json({"status": "ok", "rules": rules})
    return 0


def cmd_discover_rules_show(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    rules = service.discovery.get_discovery_rules()
    _print_json({"status": "ok", "rules": rules})
    return 0


def cmd_discover_rules_history(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    history = service.discovery.get_discovery_rule_history(limit=args.limit)
    _print_json({"status": "ok", "count": len(history), "history": history})
    return 0


def cmd_discover_rules_rollback(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    result = service.discovery.rollback_discovery_rules(args.version)
    _print_json({"status": "ok", **result})
    return 0


def cmd_discover_explain(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    explains = service.discovery.list_discovery_explain(
        ip=args.ip,
        only_kept=args.only_kept,
        max_candidates=args.max_candidates,
    )
    _print_json({"status": "ok", "count": len(explains), "discoveries": explains})
    return 0


def cmd_discover_reconcile_ip(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    seed_domains = _parse_kinds(args.seed_domains, default=[])
    result = service.discovery.reconcile_candidates_for_ip(
        args.ip,
        label=args.label,
        refresh_discovery=args.refresh_discovery,
        only_kept=not args.include_filtered,
        seed_domains=seed_domains,
    )
    _print_json(result)
    return 0


def cmd_discover_reconcile_list(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    rows = service.discovery.list_reconciliations(ip=args.ip, pending_only=args.pending_only)
    _print_json({"status": "ok", "count": len(rows), "reconciliations": rows})
    return 0


def cmd_discover_reconcile_review(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    result = service.discovery.apply_reconciliation_human_status(
        ip=args.ip,
        candidate=args.candidate,
        human_status=args.human_status,
        reason=args.reason,
        source=args.source,
        reconciliation_id=args.reconciliation_id,
        actor=args.actor,
    )
    _print_json(result)
    return 0


def cmd_discover_reconcile_pending(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    items = service.discovery.list_pending_reconciliation_items(ip=args.ip)
    _print_json({"status": "ok", "count": len(items), "items": items})
    return 0


def cmd_discover_reconcile_feedback_apply(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    result = service.discovery.apply_reconciliation_feedback(
        ip=args.ip,
        candidate=args.candidate,
        reason=args.reason,
        source=args.source,
        reconciliation_id=args.reconciliation_id,
        actor=args.actor,
        create_or_update_domain=not args.no_domain_upsert,
        set_proxy_default_target_host=not args.no_proxy_default_target,
        link_ip_domain=not args.no_link_ip_domain,
        link_domain_proxy_endpoint=not args.no_link_domain_proxy,
        link_ip_proxy_endpoint=not args.no_link_ip_proxy,
    )
    _print_json(result)
    return 0


def cmd_discover_reconcile_feedback_list(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    rows = service.discovery.list_reconciliation_feedbacks(
        ip=args.ip,
        candidate=args.candidate,
        reconciliation_id=args.reconciliation_id,
    )
    _print_json({"status": "ok", "count": len(rows), "feedbacks": rows})
    return 0


def cmd_batch_import_assets(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    summary = service.batch.import_assets(
        path=args.path,
        owner=args.owner,
        notes=args.notes,
    )
    _print_json(summary)
    return 0


def cmd_batch_asn_enrich(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    summary = service.asn.enrich_ip_assets_batch(
        source_name=args.source,
        provider=args.provider,
        only_missing=not args.force,
        batch_label=args.label,
        concurrency=args.concurrency,
        max_retries=args.max_retries,
        backoff_seconds=args.backoff_seconds,
        backoff_multiplier=args.backoff_multiplier,
        max_backoff_seconds=args.max_backoff_seconds,
        attempt_timeout_seconds=args.attempt_timeout,
    )
    _print_json(summary)
    return 0


def cmd_batch_probe(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    kinds = _parse_kinds(args.kinds, default=["dns", "ptr", "http", "https-proxy"])
    summary = service.probes.run_batch(
        kinds=kinds,
        timeout_dns=args.timeout_dns,
        timeout_ptr=args.timeout_ptr,
        timeout_http=args.timeout_http,
        timeout_proxy=args.timeout_proxy,
        http_path=args.http_path,
        https_for_http=not args.http_plain,
        proxy_target_host=args.proxy_target_host,
        proxy_target_port=args.proxy_target_port,
        save_each_probe=not args.no_save,
        batch_label=args.label,
        concurrency=args.concurrency,
        max_retries=args.max_retries,
        backoff_seconds=args.backoff_seconds,
        backoff_multiplier=args.backoff_multiplier,
        max_backoff_seconds=args.max_backoff_seconds,
        attempt_timeout_seconds=args.attempt_timeout,
    )
    _print_json(summary)
    return 0


def cmd_batch_run_all(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    kinds = _parse_kinds(args.kinds, default=["dns", "ptr", "http", "https-proxy"])
    summary = service.batch.run_all(
        asn_source=args.source,
        asn_provider=args.provider,
        asn_force=args.force,
        probe_kinds=kinds,
        batch_label=args.label,
        asn_concurrency=args.asn_concurrency,
        probe_concurrency=args.probe_concurrency,
        asn_max_retries=args.asn_max_retries,
        probe_max_retries=args.probe_max_retries,
        backoff_seconds=args.backoff_seconds,
        backoff_multiplier=args.backoff_multiplier,
        max_backoff_seconds=args.max_backoff_seconds,
        asn_attempt_timeout_seconds=args.asn_attempt_timeout,
        probe_attempt_timeout_seconds=args.probe_attempt_timeout,
    )
    _print_json(summary)
    return 0


def cmd_batch_list(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    runs = service.batch.list_runs()
    _print_json({"count": len(runs), "runs": runs})
    return 0


def cmd_import_assets_jobs(args: argparse.Namespace) -> int:
    service = ProxyAssetService(args.store)
    jobs = service.batch.list_import_jobs()
    _print_json({"count": len(jobs), "jobs": jobs})
    return 0


def cmd_import_assets_fixture_serve(args: argparse.Namespace) -> int:
    run_pagination_fixture_server(
        host=args.host,
        port=args.port,
        dataset_path=args.dataset,
    )
    return 0


def cmd_import_assets_regression(args: argparse.Namespace) -> int:
    result = run_pagination_import_regression(
        store_path=args.store,
        host=args.host,
        port=args.port,
        dataset_path=args.dataset,
        next_config_path=args.next_config,
        page_size_config_path=args.page_size_config,
        run_dry_run=not args.skip_dry_run,
        run_commit=not args.skip_commit,
        max_errors=args.max_errors,
        reset_store=not args.keep_store,
    )
    _print_json(result)
    return 0 if result.get("status") == "ok" else 1


def cmd_self_test(args: argparse.Namespace) -> int:
    suites = _parse_kinds(args.suites, default=[])
    result = run_self_tests(
        base_store_path=args.store,
        level=args.level,
        include_suites=suites or None,
        max_errors=args.max_errors,
        regression_host=args.regression_host,
        regression_port=args.regression_port,
        regression_dataset_path=args.regression_dataset,
        regression_next_config_path=args.regression_next_config,
        regression_page_size_config_path=args.regression_page_size_config,
        shared_store=args.shared_store,
        fail_fast=args.fail_fast,
    )

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("w", encoding="utf-8") as f:
            if args.compact:
                json.dump(result, f, ensure_ascii=False, separators=(",", ":"), default=str)
                f.write("\n")
            else:
                json.dump(result, f, ensure_ascii=False, indent=2, default=str)
                f.write("\n")

    _print_json(result)
    return 0 if result.get("status") == "ok" else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pam",
        description="Proxy Asset Manager - 管理自有/授权域名、IP、证书与HTTPS入口资产",
    )
    parser.add_argument(
        "--store",
        type=Path,
        default=default_store_path(),
        help="本地资产库JSON路径（默认: ./data/assets.json）",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    p1 = subparsers.add_parser("check-domain", help="校验域名TLS证书与名称匹配")
    p1.add_argument("domain", help="目标域名")
    p1.add_argument("--port", type=int, default=443)
    p1.set_defaults(func=cmd_check_domain)

    p2 = subparsers.add_parser("inspect-ip", help="从IP提取证书CN/SAN")
    p2.add_argument("ip", help="目标IP")
    p2.add_argument("--port", type=int, default=443)
    p2.add_argument("--sni", help="可选SNI，若IP直连证书依赖SNI可指定")
    p2.set_defaults(func=cmd_inspect_ip)

    p_asset = subparsers.add_parser("asset", help="资产入库与查询")
    asset_sub = p_asset.add_subparsers(dest="asset_command", required=True)

    p3 = asset_sub.add_parser("add-domain", help="校验并记录域名资产")
    p3.add_argument("domain")
    p3.add_argument("--port", type=int, default=443)
    p3.add_argument("--owner", default="self")
    p3.add_argument("--notes", default="")
    p3.set_defaults(func=cmd_asset_add_domain)

    p4 = asset_sub.add_parser("add-ip", help="提取并记录IP资产证书信息")
    p4.add_argument("ip")
    p4.add_argument("--port", type=int, default=443)
    p4.add_argument("--sni")
    p4.add_argument("--owner", default="self")
    p4.add_argument("--notes", default="")
    p4.set_defaults(func=cmd_asset_add_ip)

    p4b = asset_sub.add_parser("add-proxy-endpoint", help="记录代理入口资产（host:port）")
    p4b.add_argument("endpoint", help="代理入口，如 127.0.0.1:8080 或 [2001:db8::1]:8080")
    p4b.add_argument("--owner", default="self")
    p4b.add_argument("--notes", default="")
    p4b.add_argument("--default-target-host", help="可选，批量 https-proxy 探测默认目标")
    p4b.add_argument("--default-target-port", type=int, help="可选，批量 https-proxy 探测默认端口")
    p4b.set_defaults(func=cmd_asset_add_proxy_endpoint)

    p5 = asset_sub.add_parser("list", help="列出本地资产")
    p5.set_defaults(func=cmd_asset_list)

    p6 = asset_sub.add_parser("enrich-asn", help="为 IP 资产补齐 ASN 信息")
    p6.add_argument("--source", help="可选：指定已导入 ASN source 名称")
    p6.add_argument(
        "--provider",
        choices=["csv", "mmdb", "maxmind"],
        help="可选：按 provider 选择 source（csv/mmdb/maxmind）",
    )
    p6.add_argument("--force", action="store_true", help="覆盖已存在 asn 字段的 IP 资产")
    p6.set_defaults(func=cmd_asset_enrich_asn)

    p_asn = subparsers.add_parser("asn", help="单个 IP ASN 查询")
    asn_sub = p_asn.add_subparsers(dest="asn_lookup_command", required=True)

    p_asn_lookup = asn_sub.add_parser("lookup-ip", help="查询单个 IP ASN")
    p_asn_lookup.add_argument("ip", help="目标 IP")
    p_asn_lookup.add_argument("--source", help="可选：指定已导入 ASN source 名称")
    p_asn_lookup.add_argument(
        "--provider",
        choices=["csv", "mmdb", "maxmind"],
        help="可选：按 provider 选择 source（csv/mmdb/maxmind）",
    )
    p_asn_lookup.set_defaults(func=cmd_asn_lookup_ip)

    p_import = subparsers.add_parser("import", help="导入外部数据源")
    import_sub = p_import.add_subparsers(dest="import_command", required=True)

    p_import_asn = import_sub.add_parser("asn", help="导入/查看 ASN 数据源")
    import_asn_sub = p_import_asn.add_subparsers(dest="asn_command", required=True)

    p_csv = import_asn_sub.add_parser("csv", help="导入 GeoLite2 ASN CSV")
    p_csv.add_argument("path", type=Path, help="GeoLite2 ASN CSV 文件路径")
    p_csv.add_argument("--name", help="数据源名称（默认按文件名生成）")
    p_csv.set_defaults(func=cmd_import_asn_csv)

    p_mmdb = import_asn_sub.add_parser("mmdb", help="导入 GeoLite2 ASN MMDB")
    p_mmdb.add_argument("path", type=Path, help="GeoLite2 ASN MMDB 文件路径")
    p_mmdb.add_argument("--name", help="数据源名称（默认按文件名生成）")
    p_mmdb.set_defaults(func=cmd_import_asn_mmdb)

    p_maxmind = import_asn_sub.add_parser(
        "maxmind",
        help="注册 MaxMind GeoIP Web Services ASN source（凭据从环境变量读取）",
    )
    p_maxmind.add_argument("--name", help="数据源名称（默认: maxmind-web）")
    p_maxmind.set_defaults(func=cmd_import_asn_maxmind)

    p_list = import_asn_sub.add_parser("list", help="列出已注册 ASN source")
    p_list.set_defaults(func=cmd_import_asn_list)

    p_import_passive = import_sub.add_parser("passive", help="导入/查看被动增强源（passive_only）")
    import_passive_sub = p_import_passive.add_subparsers(dest="passive_command", required=True)

    p_passive_local_clue = import_passive_sub.add_parser(
        "local-clue",
        help="注册本地被动线索文件（JSON）作为增强源",
    )
    p_passive_local_clue.add_argument("path", type=Path, help="本地 JSON 线索文件路径")
    p_passive_local_clue.add_argument("--name", help="数据源名称（默认: local-clue:<filename>）")
    p_passive_local_clue.set_defaults(func=cmd_import_passive_local_clue)

    p_passive_ct_log = import_passive_sub.add_parser(
        "ct-log",
        help="注册 CT Log 被动增强源（默认 crt.sh JSON，公开线索）",
    )
    p_passive_ct_log.add_argument("--name", help="数据源名称（默认: ct-log:crtsh）")
    p_passive_ct_log.add_argument("--provider", default="crt.sh", choices=["crt.sh"], help="CT 数据源提供方（默认 crt.sh）")
    p_passive_ct_log.add_argument("--timeout", type=float, default=10.0, help="HTTP 查询超时秒数，默认 10")
    p_passive_ct_log.add_argument("--max-results", type=int, default=200, help="单次 enrichment 最多返回记录数，默认 200")
    p_passive_ct_log.add_argument("--no-wildcard", action="store_true", help="只查询 seed 本身，不追加 %%.seed 子域查询")
    p_passive_ct_log.set_defaults(func=cmd_import_passive_ct_log)

    p_passive_list = import_passive_sub.add_parser("list", help="列出已注册 passive enrichment source")
    p_passive_list.set_defaults(func=cmd_import_passive_list)

    p_import_assets = import_sub.add_parser("assets", help="从真实资产数据源适配导入资产")
    import_assets_sub = p_import_assets.add_subparsers(dest="import_assets_command", required=True)

    p_import_assets_external = import_assets_sub.add_parser("external", help="按适配器配置导入外部资产")
    p_import_assets_external.add_argument("config", type=Path, help="适配器配置 JSON 文件路径")
    p_import_assets_external.add_argument("--dry-run", action="store_true", help="仅解析/映射，不写入 store")
    p_import_assets_external.add_argument(
        "--max-errors",
        type=int,
        default=50,
        help="错误明细最多保留条数，默认 50",
    )
    p_import_assets_external.set_defaults(func=cmd_import_assets_external)

    p_import_assets_jobs = import_assets_sub.add_parser("jobs", help="查看导入审计任务（import job）历史")
    p_import_assets_jobs.set_defaults(func=cmd_import_assets_jobs)

    p_import_assets_fixture_serve = import_assets_sub.add_parser(
        "fixture-serve",
        help="启动本地分页回归测试 HTTP 服务（next_page_url + page+size）",
    )
    p_import_assets_fixture_serve.add_argument("--host", default="127.0.0.1", help="监听地址，默认 127.0.0.1")
    p_import_assets_fixture_serve.add_argument("--port", type=int, default=18080, help="监听端口，默认 18080")
    p_import_assets_fixture_serve.add_argument(
        "--dataset",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "examples" / "pagination_fixture_data.json",
        help="样例数据 JSON 路径",
    )
    p_import_assets_fixture_serve.set_defaults(func=cmd_import_assets_fixture_serve)

    p_import_assets_regression = import_assets_sub.add_parser(
        "regression",
        help="一键执行本地分页回归（自动拉起 fixture + next/page-size dry-run/commit + 断言）",
    )
    p_import_assets_regression.add_argument("--host", default="127.0.0.1", help="fixture 监听地址，默认 127.0.0.1")
    p_import_assets_regression.add_argument("--port", type=int, default=18080, help="fixture 监听端口，默认 18080")
    p_import_assets_regression.add_argument(
        "--dataset",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "examples" / "pagination_fixture_data.json",
        help="fixture 样例数据 JSON 路径",
    )
    p_import_assets_regression.add_argument(
        "--next-config",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "examples" / "importer_http_json_next_page_fixture.sample.json",
        help="next_page_url 回归配置路径",
    )
    p_import_assets_regression.add_argument(
        "--page-size-config",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "examples" / "importer_http_json_page_size_fixture.sample.json",
        help="page+size 回归配置路径",
    )
    p_import_assets_regression.add_argument("--skip-dry-run", action="store_true", help="跳过 dry-run 两步")
    p_import_assets_regression.add_argument("--skip-commit", action="store_true", help="跳过 commit 两步")
    p_import_assets_regression.add_argument("--keep-store", action="store_true", help="不清理 store，保留既有数据")
    p_import_assets_regression.add_argument("--max-errors", type=int, default=50, help="导入错误明细上限，默认 50")
    p_import_assets_regression.set_defaults(func=cmd_import_assets_regression)

    p_analyze = subparsers.add_parser(
        "analyze",
        help="统一分析入口：稳定输入/输出契约（ip 必填，domain 可选）",
    )
    analyze_sub = p_analyze.add_subparsers(dest="analyze_command", required=True)

    p_analyze_target = analyze_sub.add_parser(
        "target",
        help="执行统一分析（ip + 可选 domain），输出 input/domain_probe/signals/discovery/reconciliation/errors/meta",
    )
    p_analyze_target.add_argument("ip", help="目标 IP")
    p_analyze_target.add_argument("--domain", help="可选：目标域名，提供时触发 DNS/HTTP/HTTPS/TLS/SNI 信号回流")
    p_analyze_target.add_argument("--label", help="分析标签")
    p_analyze_target.add_argument("--source", help="可选：ASN source 名称")
    p_analyze_target.add_argument(
        "--provider",
        choices=["csv", "mmdb", "maxmind"],
        help="可选：ASN provider（csv/mmdb/maxmind）",
    )
    p_analyze_target.add_argument("--rules", type=Path, help="可选：候选过滤规则 JSON")
    p_analyze_target.add_argument("--seed-domains", help="可选：逗号分隔 seed 域名")
    p_analyze_target.add_argument("--explain-limit", type=int, default=12, help="discovery explain 展示候选上限")
    p_analyze_target.add_argument("--no-reconcile", action="store_true", help="只做 analyze+discovery，不执行 reconcile")
    p_analyze_target.add_argument("--no-save", action="store_true", help="不写入分析记录（仍可写单次 probe/discovery）")
    p_analyze_target.add_argument("--timeout-dns", type=float, default=6.0, help="domain DNS 探测超时")
    p_analyze_target.add_argument("--timeout-http", type=float, default=8.0, help="domain HTTP/HTTPS 探测超时")
    p_analyze_target.add_argument("--timeout-tls", type=float, default=8.0, help="TLS 探测超时（预留）")
    p_analyze_target.add_argument("--tls-port", type=int, default=443, help="TLS 探测端口，默认 443")
    p_analyze_target.add_argument("--http-path", default="/", help="HTTP/HTTPS 请求路径，默认 /")
    p_analyze_target.set_defaults(func=cmd_analyze_target)

    p_analyze_list = analyze_sub.add_parser("list", help="查看 analyze 历史（支持按 ip/domain 过滤）")
    p_analyze_list.add_argument("--ip", help="可选：按目标 IP 过滤")
    p_analyze_list.add_argument("--domain", help="可选：按 domain 过滤")
    p_analyze_list.set_defaults(func=cmd_analyze_list)

    p_analyze_schema = analyze_sub.add_parser("schema", help="输出 analyze 输入/输出契约 schema")
    p_analyze_schema.add_argument("--output", type=Path, help="可选：将 schema 写入 JSON 文件")
    p_analyze_schema.add_argument("--compact", action="store_true", help="与 --output 配合，写入紧凑 JSON")
    p_analyze_schema.set_defaults(func=cmd_analyze_schema)

    p_probe = subparsers.add_parser(
        "probe",
        help="主动探测（仅用于自有/授权资产治理：DNS/PTR/HTTP/HTTPS代理基础可用性）",
    )
    probe_sub = p_probe.add_subparsers(dest="probe_command", required=True)

    p_probe_dns = probe_sub.add_parser("dns", help="DNS解析探测（A/AAAA）")
    p_probe_dns.add_argument("domain", help="目标域名")
    p_probe_dns.add_argument("--timeout", type=float, default=6.0)
    p_probe_dns.add_argument("--no-save", action="store_true", help="仅输出结果，不写入 store")
    p_probe_dns.set_defaults(func=cmd_probe_dns)

    p_probe_ptr = probe_sub.add_parser("ptr", help="PTR反向解析探测")
    p_probe_ptr.add_argument("ip", help="目标IP")
    p_probe_ptr.add_argument("--timeout", type=float, default=6.0)
    p_probe_ptr.add_argument("--no-save", action="store_true", help="仅输出结果，不写入 store")
    p_probe_ptr.set_defaults(func=cmd_probe_ptr)

    p_probe_http = probe_sub.add_parser("http", help="HTTP/HTTPS标题与Server头探测")
    p_probe_http.add_argument("host", help="目标域名或IP")
    p_probe_http.add_argument("--https", action="store_true", help="使用HTTPS请求（默认HTTP）")
    p_probe_http.add_argument("--port", type=int, help="端口（默认HTTP=80，HTTPS=443）")
    p_probe_http.add_argument("--path", default="/", help="请求路径，默认 /")
    p_probe_http.add_argument("--host-header", help="可选Host头（用于IP直连场景）")
    p_probe_http.add_argument("--timeout", type=float, default=8.0)
    p_probe_http.add_argument("--no-save", action="store_true", help="仅输出结果，不写入 store")
    p_probe_http.set_defaults(func=cmd_probe_http)

    p_probe_proxy = probe_sub.add_parser(
        "https-proxy",
        help="HTTPS代理可用性检查（CONNECT连通性、目标证书、可选出口IP）",
    )
    p_probe_proxy.add_argument("proxy_host", help="代理主机")
    p_probe_proxy.add_argument("proxy_port", type=int, help="代理端口")
    p_probe_proxy.add_argument(
        "--target-host",
        default="example.com",
        help="CONNECT目标主机（默认 example.com，建议替换为自有/授权目标）",
    )
    p_probe_proxy.add_argument("--target-port", type=int, default=443)
    p_probe_proxy.add_argument("--timeout", type=float, default=10.0)
    p_probe_proxy.add_argument("--no-exit-ip", action="store_true", help="不做出口IP探测")
    p_probe_proxy.add_argument(
        "--exit-ip-url",
        default="http://api.ipify.org/",
        help="出口IP探测URL（仅支持HTTP URL）",
    )
    p_probe_proxy.add_argument("--no-save", action="store_true", help="仅输出结果，不写入 store")
    p_probe_proxy.set_defaults(func=cmd_probe_https_proxy)

    p_probe_list = probe_sub.add_parser("list", help="列出已保存的探测结果")
    p_probe_list.set_defaults(func=cmd_probe_list)

    p_discover = subparsers.add_parser("discover", help="域名反推 / 关联发现（被动线索）")
    discover_sub = p_discover.add_subparsers(dest="discover_command", required=True)

    p_discover_passive = discover_sub.add_parser(
        "passive-enrich-ip",
        help="执行单 IP 被动增强（仅从已注册 passive source 读取线索）",
    )
    p_discover_passive.add_argument("ip", help="目标 IP")
    p_discover_passive.add_argument("--source", help="可选：指定 passive source 名称")
    p_discover_passive.add_argument(
        "--seed-domains",
        help="可选：逗号分隔 seed 域名（CT source 场景建议提供）",
    )
    p_discover_passive.set_defaults(func=cmd_discover_passive_enrich_ip)

    p_discover_generate = discover_sub.add_parser("generate-ip", help="对单个 IP 生成候选域名/关联线索")
    p_discover_generate.add_argument("ip", help="目标 IP")
    p_discover_generate.add_argument("--label", help="本次发现任务标签")
    p_discover_generate.add_argument("--rules", type=Path, help="可选：候选过滤/白黑名单规则 JSON 文件")
    p_discover_generate.add_argument("--source", help="可选：ASN source 名称（用于补充 ASN/IP段上下文）")
    p_discover_generate.add_argument(
        "--provider",
        choices=["csv", "mmdb", "maxmind"],
        help="可选：ASN provider（csv/mmdb/maxmind）",
    )
    p_discover_generate.add_argument(
        "--seed-domains",
        help="可选：逗号分隔 seed 域名（用于 CT 被动查询上下文）",
    )
    p_discover_generate.add_argument(
        "--explain-limit",
        type=int,
        default=12,
        help="explain 压缩视图最多展示候选数（默认 12）",
    )
    p_discover_generate.set_defaults(func=cmd_discover_generate_ip)

    p_discover_list = discover_sub.add_parser("list", help="查看已保存的发现结果")
    p_discover_list.add_argument("--ip", help="可选：按目标 IP 过滤")
    p_discover_list.add_argument("--only-kept", action="store_true", help="仅输出过滤后保留的候选")
    p_discover_list.set_defaults(func=cmd_discover_list)

    p_discover_rules = discover_sub.add_parser("rules", help="管理 discovery 过滤/白黑名单规则")
    discover_rules_sub = p_discover_rules.add_subparsers(dest="discover_rules_command", required=True)

    p_discover_rules_set = discover_rules_sub.add_parser("set", help="从 JSON 文件写入规则到 store")
    p_discover_rules_set.add_argument("path", type=Path, help="规则 JSON 文件路径")
    p_discover_rules_set.set_defaults(func=cmd_discover_rules_set)

    p_discover_rules_show = discover_rules_sub.add_parser("show", help="查看当前生效规则（默认+store）")
    p_discover_rules_show.set_defaults(func=cmd_discover_rules_show)

    p_discover_rules_history = discover_rules_sub.add_parser("history", help="查看规则版本历史")
    p_discover_rules_history.add_argument("--limit", type=int, help="仅显示最近 N 条版本记录")
    p_discover_rules_history.set_defaults(func=cmd_discover_rules_history)

    p_discover_rules_rollback = discover_rules_sub.add_parser("rollback", help="回滚到指定规则版本")
    p_discover_rules_rollback.add_argument("version", type=int, help="要回滚到的历史版本号")
    p_discover_rules_rollback.set_defaults(func=cmd_discover_rules_rollback)

    p_discover_explain = discover_sub.add_parser("explain", help="查看 discovery explain/summary 压缩视图")
    p_discover_explain.add_argument("--ip", help="可选：按目标 IP 过滤")
    p_discover_explain.add_argument("--only-kept", action="store_true", help="仅展示 kept 候选")
    p_discover_explain.add_argument("--max-candidates", type=int, default=12, help="每条 discovery 最多展示候选数")
    p_discover_explain.set_defaults(func=cmd_discover_explain)

    p_discover_reconcile = discover_sub.add_parser(
        "reconcile-ip",
        help="将 discover/passive 候选与真实资产交叉归并（已确认/高疑似/待人工确认）",
    )
    p_discover_reconcile.add_argument("ip", help="目标 IP")
    p_discover_reconcile.add_argument("--label", help="归并任务标签")
    p_discover_reconcile.add_argument("--refresh-discovery", action="store_true", help="执行归并前先重新生成 discovery")
    p_discover_reconcile.add_argument("--include-filtered", action="store_true", help="默认仅归并 kept 候选，开启后包含 filtered 候选")
    p_discover_reconcile.add_argument("--seed-domains", help="可选：逗号分隔 seed 域名（refresh-discovery 时透传）")
    p_discover_reconcile.set_defaults(func=cmd_discover_reconcile_ip)

    p_discover_reconcile_list = discover_sub.add_parser("reconcile-list", help="查看归并结果历史")
    p_discover_reconcile_list.add_argument("--ip", help="可选：按目标 IP 过滤")
    p_discover_reconcile_list.add_argument("--pending-only", action="store_true", help="仅显示仍有待人工处理项的归并记录")
    p_discover_reconcile_list.set_defaults(func=cmd_discover_reconcile_list)

    p_discover_reconcile_review = discover_sub.add_parser(
        "reconcile-review",
        help="对单条归并候选执行人工状态流转（confirmed/rejected/ignored/needs_review）",
    )
    p_discover_reconcile_review.add_argument("ip", help="目标 IP")
    p_discover_reconcile_review.add_argument("candidate", help="候选域名")
    p_discover_reconcile_review.add_argument(
        "--human-status",
        required=True,
        choices=["confirmed", "rejected", "ignored", "needs_review"],
        help="人工状态",
    )
    p_discover_reconcile_review.add_argument("--reason", required=True, help="人工处理原因")
    p_discover_reconcile_review.add_argument(
        "--source",
        default="cli:manual",
        help="人工处理来源（默认 cli:manual）",
    )
    p_discover_reconcile_review.add_argument("--actor", help="操作者标识（可选）")
    p_discover_reconcile_review.add_argument("--reconciliation-id", help="可选：指定归并记录 ID")
    p_discover_reconcile_review.set_defaults(func=cmd_discover_reconcile_review)

    p_discover_reconcile_pending = discover_sub.add_parser(
        "reconcile-pending",
        help="查看待人工处理（human_status=needs_review）的归并候选",
    )
    p_discover_reconcile_pending.add_argument("--ip", help="可选：按目标 IP 过滤")
    p_discover_reconcile_pending.set_defaults(func=cmd_discover_reconcile_pending)

    p_discover_reconcile_feedback = discover_sub.add_parser(
        "reconcile-feedback",
        help="将人工 confirmed 的候选显式反哺资产库（默认不自动写库）",
    )
    reconcile_feedback_sub = p_discover_reconcile_feedback.add_subparsers(
        dest="discover_reconcile_feedback_command",
        required=True,
    )

    p_discover_reconcile_feedback_apply = reconcile_feedback_sub.add_parser(
        "apply",
        help="执行反哺：domain upsert、关联关系、proxy_endpoint.default_target_host 补齐",
    )
    p_discover_reconcile_feedback_apply.add_argument("ip", help="目标 IP")
    p_discover_reconcile_feedback_apply.add_argument("candidate", help="候选域名")
    p_discover_reconcile_feedback_apply.add_argument("--reason", required=True, help="反哺原因")
    p_discover_reconcile_feedback_apply.add_argument(
        "--source",
        default="cli:feedback",
        help="反哺来源（默认 cli:feedback）",
    )
    p_discover_reconcile_feedback_apply.add_argument("--actor", help="操作者标识（可选）")
    p_discover_reconcile_feedback_apply.add_argument("--reconciliation-id", help="可选：指定归并记录 ID")
    p_discover_reconcile_feedback_apply.add_argument("--no-domain-upsert", action="store_true", help="不创建/更新 domain 资产")
    p_discover_reconcile_feedback_apply.add_argument("--no-proxy-default-target", action="store_true", help="不补齐 proxy_endpoint.default_target_host")
    p_discover_reconcile_feedback_apply.add_argument("--no-link-ip-domain", action="store_true", help="不建立 ip->domain 关系")
    p_discover_reconcile_feedback_apply.add_argument("--no-link-domain-proxy", action="store_true", help="不建立 domain->proxy_endpoint 关系")
    p_discover_reconcile_feedback_apply.add_argument("--no-link-ip-proxy", action="store_true", help="不建立 ip->proxy_endpoint 关系")
    p_discover_reconcile_feedback_apply.set_defaults(func=cmd_discover_reconcile_feedback_apply)

    p_discover_reconcile_feedback_list = reconcile_feedback_sub.add_parser(
        "list",
        help="查看已反哺记录",
    )
    p_discover_reconcile_feedback_list.add_argument("--ip", help="可选：按目标 IP 过滤")
    p_discover_reconcile_feedback_list.add_argument("--candidate", help="可选：按候选域名过滤")
    p_discover_reconcile_feedback_list.add_argument("--reconciliation-id", help="可选：按归并记录 ID 过滤")
    p_discover_reconcile_feedback_list.set_defaults(func=cmd_discover_reconcile_feedback_list)

    p_batch = subparsers.add_parser("batch", help="批量导入/批量 enrichment/批量探测")
    batch_sub = p_batch.add_subparsers(dest="batch_command", required=True)

    p_batch_import = batch_sub.add_parser("import-assets", help="批量导入资产（JSON/CSV）")
    p_batch_import.add_argument("path", type=Path, help="输入文件路径（.json/.csv）")
    p_batch_import.add_argument("--owner", default="self", help="默认 owner")
    p_batch_import.add_argument("--notes", default="", help="默认 notes")
    p_batch_import.set_defaults(func=cmd_batch_import_assets)

    p_batch_asn = batch_sub.add_parser("asn-enrich", help="批量 ASN enrichment（针对全部IP资产）")
    p_batch_asn.add_argument("--source", help="可选：指定已导入 ASN source 名称")
    p_batch_asn.add_argument(
        "--provider",
        choices=["csv", "mmdb", "maxmind"],
        help="可选：按 provider 选择 source（csv/mmdb/maxmind）",
    )
    p_batch_asn.add_argument("--force", action="store_true", help="覆盖已存在 ASN 的 IP 资产")
    p_batch_asn.add_argument("--label", help="批量任务标签")
    p_batch_asn.add_argument("--concurrency", type=int, default=4, help="并发 worker 数，默认 4")
    p_batch_asn.add_argument("--max-retries", type=int, default=1, help="失败后最大重试次数，默认 1")
    p_batch_asn.add_argument("--backoff-seconds", type=float, default=0.5, help="重试基础退避秒数，默认 0.5")
    p_batch_asn.add_argument("--backoff-multiplier", type=float, default=2.0, help="退避倍率，默认 2.0")
    p_batch_asn.add_argument("--max-backoff-seconds", type=float, default=8.0, help="退避上限秒数，默认 8")
    p_batch_asn.add_argument("--attempt-timeout", type=float, help="单次 attempt 超时秒数（可选）")
    p_batch_asn.set_defaults(func=cmd_batch_asn_enrich)

    p_batch_probe = batch_sub.add_parser("probe", help="批量 probe（按资产类型自动选择）")
    p_batch_probe.add_argument(
        "--kinds",
        help="逗号分隔：dns,ptr,http,https-proxy；默认全部",
    )
    p_batch_probe.add_argument("--label", help="批量任务标签")
    p_batch_probe.add_argument("--timeout-dns", type=float, default=6.0)
    p_batch_probe.add_argument("--timeout-ptr", type=float, default=6.0)
    p_batch_probe.add_argument("--timeout-http", type=float, default=8.0)
    p_batch_probe.add_argument("--timeout-proxy", type=float, default=10.0)
    p_batch_probe.add_argument("--http-path", default="/", help="HTTP探测路径")
    p_batch_probe.add_argument("--http-plain", action="store_true", help="HTTP探测使用明文HTTP（默认HTTPS）")
    p_batch_probe.add_argument("--proxy-target-host", default="example.com", help="proxy探测默认目标主机")
    p_batch_probe.add_argument("--proxy-target-port", type=int, default=443, help="proxy探测默认目标端口")
    p_batch_probe.add_argument("--no-save", action="store_true", help="仅输出摘要，不保存单次探测记录")
    p_batch_probe.add_argument("--concurrency", type=int, default=4, help="并发 worker 数，默认 4")
    p_batch_probe.add_argument("--max-retries", type=int, default=1, help="失败后最大重试次数，默认 1")
    p_batch_probe.add_argument("--backoff-seconds", type=float, default=0.5, help="重试基础退避秒数，默认 0.5")
    p_batch_probe.add_argument("--backoff-multiplier", type=float, default=2.0, help="退避倍率，默认 2.0")
    p_batch_probe.add_argument("--max-backoff-seconds", type=float, default=8.0, help="退避上限秒数，默认 8")
    p_batch_probe.add_argument("--attempt-timeout", type=float, help="单次 attempt 超时秒数（可选）")
    p_batch_probe.set_defaults(func=cmd_batch_probe)

    p_batch_run_all = batch_sub.add_parser("run-all", help="批量执行 ASN enrichment + probe")
    p_batch_run_all.add_argument("--source", help="可选：指定已导入 ASN source 名称")
    p_batch_run_all.add_argument(
        "--provider",
        choices=["csv", "mmdb", "maxmind"],
        help="可选：按 provider 选择 source（csv/mmdb/maxmind）",
    )
    p_batch_run_all.add_argument("--force", action="store_true", help="ASN enrichment 覆盖已存在 ASN")
    p_batch_run_all.add_argument("--kinds", help="探测类型：dns,ptr,http,https-proxy（默认全部）")
    p_batch_run_all.add_argument("--label", help="批量任务标签")
    p_batch_run_all.add_argument("--asn-concurrency", type=int, default=4, help="ASN 批处理并发 worker 数")
    p_batch_run_all.add_argument("--probe-concurrency", type=int, default=4, help="Probe 批处理并发 worker 数")
    p_batch_run_all.add_argument("--asn-max-retries", type=int, default=1, help="ASN 最大重试次数")
    p_batch_run_all.add_argument("--probe-max-retries", type=int, default=1, help="Probe 最大重试次数")
    p_batch_run_all.add_argument("--backoff-seconds", type=float, default=0.5, help="重试基础退避秒数")
    p_batch_run_all.add_argument("--backoff-multiplier", type=float, default=2.0, help="退避倍率")
    p_batch_run_all.add_argument("--max-backoff-seconds", type=float, default=8.0, help="退避上限秒数")
    p_batch_run_all.add_argument("--asn-attempt-timeout", type=float, help="ASN 单次 attempt 超时秒数")
    p_batch_run_all.add_argument("--probe-attempt-timeout", type=float, help="Probe 单次 attempt 超时秒数")
    p_batch_run_all.set_defaults(func=cmd_batch_run_all)

    p_batch_list = batch_sub.add_parser("list", help="列出批量任务历史摘要")
    p_batch_list.set_defaults(func=cmd_batch_list)

    p_self_test = subparsers.add_parser(
        "self-test",
        help="统一自检入口（CLI 可用性 + importer 分页回归 + store/规则/发现链路）",
    )
    p_self_test.add_argument(
        "--level",
        choices=sorted(DEFAULT_SUITES_BY_LEVEL.keys()),
        default="smoke",
        help="自检级别：smoke/full（默认 smoke）",
    )
    p_self_test.add_argument(
        "--suites",
        help=f"仅运行指定 suite，逗号分隔，可选: {','.join(ALL_SUITES)}",
    )
    p_self_test.add_argument("--max-errors", type=int, default=50, help="importer 回归错误明细上限，默认 50")
    p_self_test.add_argument("--fail-fast", action="store_true", help="遇到失败后立即停止后续 suite")
    p_self_test.add_argument("--shared-store", action="store_true", help="使用 --store 指定的共享 store（默认使用隔离临时 store）")
    p_self_test.add_argument("--regression-host", default="127.0.0.1", help="分页回归 fixture 监听地址")
    p_self_test.add_argument("--regression-port", type=int, default=18080, help="分页回归 fixture 监听端口")
    p_self_test.add_argument(
        "--regression-dataset",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "examples" / "pagination_fixture_data.json",
        help="分页回归 fixture 样例数据 JSON 路径",
    )
    p_self_test.add_argument(
        "--regression-next-config",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "examples" / "importer_http_json_next_page_fixture.sample.json",
        help="分页回归 next_page_url 配置",
    )
    p_self_test.add_argument(
        "--regression-page-size-config",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "examples" / "importer_http_json_page_size_fixture.sample.json",
        help="分页回归 page+size 配置",
    )
    p_self_test.add_argument("--output", type=Path, help="可选：将结构化结果写入 JSON 文件")
    p_self_test.add_argument("--compact", action="store_true", help="写入 --output 时使用紧凑 JSON（单行）")
    p_self_test.set_defaults(func=cmd_self_test)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
