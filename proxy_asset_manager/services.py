from __future__ import annotations

import csv
import ipaddress
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .asn import (
    MaxMindWebAsnLookup,
    build_lookup,
    detect_source_kind,
    preview_csv,
    preview_mmdb,
)
from .importers import ExternalAssetImporterService
from .passive_enrichment import CtLogCrtShSource, LocalClueFileSource
from .probes import probe_dns_resolution, probe_http_endpoint, probe_https_proxy, probe_ptr
from .store import AssetStore, utc_now_iso
from .tls_checks import inspect_ip_certificate, validate_domain_tls


@dataclass
class RetryConfig:
    max_retries: int = 1
    backoff_seconds: float = 0.5
    backoff_multiplier: float = 2.0
    max_backoff_seconds: float = 8.0


def _sanitize_non_negative_int(value: int, *, field: str) -> int:
    if value < 0:
        raise ValueError(f"{field} must be >= 0")
    return value


def _sanitize_positive_int(value: int, *, field: str) -> int:
    if value < 1:
        raise ValueError(f"{field} must be >= 1")
    return value


def _sanitize_positive_float(value: float, *, field: str) -> float:
    if value <= 0:
        raise ValueError(f"{field} must be > 0")
    return value


def _call_with_optional_timeout(fn, *, timeout_seconds: Optional[float]):  # noqa: ANN001
    if timeout_seconds is None:
        return fn()

    timeout = _sanitize_positive_float(timeout_seconds, field="attempt_timeout_seconds")
    executor = ThreadPoolExecutor(max_workers=1)
    future = executor.submit(fn)
    try:
        return future.result(timeout=timeout)
    except TimeoutError:
        future.cancel()
        raise
    finally:
        executor.shutdown(wait=False, cancel_futures=True)


def _execute_with_retry(
    call_fn,  # noqa: ANN001
    *,
    success_fn,  # noqa: ANN001
    retry_config: RetryConfig,
    attempt_timeout_seconds: Optional[float] = None,
    reason_fn=None,  # noqa: ANN001
) -> Dict[str, Any]:
    max_retries = _sanitize_non_negative_int(retry_config.max_retries, field="max_retries")
    backoff_seconds = max(retry_config.backoff_seconds, 0.0)
    backoff_multiplier = max(retry_config.backoff_multiplier, 1.0)
    max_backoff_seconds = max(retry_config.max_backoff_seconds, 0.0)

    attempts: List[Dict[str, Any]] = []
    total_attempts = max_retries + 1
    current_backoff = backoff_seconds
    last_result: Any = None
    last_reason: Optional[str] = None

    for attempt in range(1, total_attempts + 1):
        try:
            result = _call_with_optional_timeout(call_fn, timeout_seconds=attempt_timeout_seconds)
            last_result = result
            if success_fn(result):
                attempts.append({"attempt": attempt, "status": "ok"})
                return {
                    "ok": True,
                    "result": result,
                    "attempts": attempts,
                    "attempts_used": attempt,
                    "retries_used": attempt - 1,
                    "final_status": "success",
                }

            reason = reason_fn(result) if reason_fn else "result_not_ok"
            last_reason = reason
            attempts.append({"attempt": attempt, "status": "failed", "reason": reason})
        except TimeoutError:
            last_reason = "attempt_timeout"
            attempts.append({"attempt": attempt, "status": "error", "reason": "attempt_timeout"})
        except Exception as exc:  # noqa: BLE001
            last_reason = str(exc)
            attempts.append({"attempt": attempt, "status": "error", "reason": str(exc)})

        if attempt < total_attempts and current_backoff > 0:
            time.sleep(current_backoff)
            current_backoff = min(max_backoff_seconds, current_backoff * backoff_multiplier) if max_backoff_seconds else current_backoff * backoff_multiplier

    return {
        "ok": False,
        "result": last_result,
        "attempts": attempts,
        "attempts_used": total_attempts,
        "retries_used": max_retries,
        "final_status": "failed",
        "reason": last_reason or "retry_exhausted",
    }


class TlsService:
    def check_domain(self, domain: str, port: int = 443) -> Dict[str, Any]:
        return validate_domain_tls(domain, port)

    def inspect_ip(self, ip: str, port: int = 443, sni: Optional[str] = None) -> Dict[str, Any]:
        return inspect_ip_certificate(ip, port, sni)


class AssetService:
    def __init__(self, store: AssetStore, tls_service: Optional[TlsService] = None) -> None:
        self.store = store
        self.tls_service = tls_service or TlsService()

    def add_domain_asset(self, domain: str, port: int, owner: str, notes: str) -> Dict[str, Any]:
        result = self.tls_service.check_domain(domain, port)
        entry = {
            "type": "domain",
            "value": domain,
            "port": port,
            "owner": owner,
            "notes": notes,
            "tls": {
                "subject_cn": result.get("subject_cn"),
                "san_dns": result.get("san_dns"),
                "not_after": result.get("not_after"),
                "days_until_expiry": result.get("days_until_expiry"),
                "name_covered": result.get("name_covered"),
            },
            "checked_at": result.get("checked_at"),
        }
        return self.store.add_asset(entry)

    def add_ip_asset(self, ip: str, port: int, sni: Optional[str], owner: str, notes: str) -> Dict[str, Any]:
        result = self.tls_service.inspect_ip(ip, port, sni)
        entry = {
            "type": "ip",
            "value": ip,
            "port": port,
            "sni": sni,
            "owner": owner,
            "notes": notes,
            "tls": {
                "subject_cn": result.get("subject_cn"),
                "san_dns": result.get("san_dns"),
                "not_after": result.get("not_after"),
                "days_until_expiry": result.get("days_until_expiry"),
            },
            "checked_at": result.get("checked_at"),
        }
        return self.store.add_asset(entry)

    def add_proxy_endpoint_asset(
        self,
        endpoint: str,
        owner: str,
        notes: str,
        default_target_host: Optional[str] = None,
        default_target_port: Optional[int] = None,
    ) -> Dict[str, Any]:
        host, port = _parse_proxy_endpoint(endpoint)
        entry = {
            "type": "proxy_endpoint",
            "value": f"{host}:{port}",
            "host": host,
            "port": port,
            "owner": owner,
            "notes": notes,
            "default_target_host": default_target_host,
            "default_target_port": default_target_port,
            "checked_at": utc_now_iso(),
        }
        return self.store.add_asset(entry)

    def list_assets(self) -> List[Dict[str, Any]]:
        return self.store.list_assets()


class AsnService:
    MAXMIND_WEB_KIND = "maxmind_web"

    def __init__(self, store: AssetStore) -> None:
        self.store = store

    def register_source(self, path: Path, *, name: Optional[str] = None, kind: Optional[str] = None) -> Dict[str, Any]:
        kind = kind or detect_source_kind(path)
        path = path.resolve()
        if not path.exists():
            raise FileNotFoundError(path)

        if kind == "csv":
            preview = preview_csv(path)
        elif kind == "mmdb":
            preview = preview_mmdb(path)
        else:
            raise ValueError(f"Unsupported ASN source kind: {kind}")

        source_name = name or f"{kind}:{path.stem}"
        source = {
            "name": source_name,
            "kind": kind,
            "path": str(path),
            "meta": preview,
        }
        return self.store.register_asn_source(source)

    def register_maxmind_web_source(self, *, name: Optional[str] = None) -> Dict[str, Any]:
        source_name = name or "maxmind-web"
        # 验证环境变量是否齐全（不保存敏感信息）
        _ = MaxMindWebAsnLookup.from_env(source_name=source_name)
        source = {
            "name": source_name,
            "kind": self.MAXMIND_WEB_KIND,
            "path": "env://maxmind",
            "meta": {
                "kind": self.MAXMIND_WEB_KIND,
                "auth": "env:MAXMIND_ACCOUNT_ID+MAXMIND_LICENSE_KEY",
            },
        }
        return self.store.register_asn_source(source)

    def list_sources(self) -> List[Dict[str, Any]]:
        return self.store.get_asn_sources()

    def query_ip(self, ip: str, *, source_name: Optional[str] = None, provider: Optional[str] = None) -> Dict[str, Any]:
        ipaddress.ip_address(ip)

        source = self._resolve_source(source_name=source_name, provider=provider)
        if source is None:
            raise ValueError("No ASN source configured. Please import/register ASN source first.")

        lookup = self._build_lookup_for_source(source)
        asn = lookup.lookup(ip)

        return {
            "status": "ok",
            "ip": ip,
            "source": source,
            "asn": asn,
        }

    def enrich_ip_assets(
        self,
        *,
        source_name: Optional[str] = None,
        provider: Optional[str] = None,
        only_missing: bool = True,
    ) -> Dict[str, Any]:
        source = self._resolve_source(source_name=source_name, provider=provider)
        if source is None:
            raise ValueError("No ASN source configured. Please import/register ASN source first.")

        lookup = self._build_lookup_for_source(source)

        assets = self.store.list_assets()
        updated_count = 0
        skipped_non_ip = 0
        skipped_invalid_ip = 0
        skipped_existing = 0

        for asset in assets:
            if asset.get("type") != "ip":
                skipped_non_ip += 1
                continue

            ip = asset.get("value")
            if not isinstance(ip, str):
                skipped_invalid_ip += 1
                continue

            try:
                ipaddress.ip_address(ip)
            except ValueError:
                skipped_invalid_ip += 1
                continue

            if only_missing and asset.get("asn"):
                skipped_existing += 1
                continue

            asn_data = lookup.lookup(ip)
            if asn_data:
                asset["asn"] = asn_data
                asset["asn_updated_at"] = utc_now_iso()
                updated_count += 1

        self.store.save_assets(assets)

        return {
            "status": "ok",
            "provider": source.get("kind"),
            "source": source,
            "updated": updated_count,
            "total_assets": len(assets),
            "skipped_non_ip": skipped_non_ip,
            "skipped_invalid_ip": skipped_invalid_ip,
            "skipped_existing_asn": skipped_existing,
        }

    def enrich_ip_assets_batch(
        self,
        *,
        source_name: Optional[str] = None,
        provider: Optional[str] = None,
        only_missing: bool = True,
        batch_label: Optional[str] = None,
        concurrency: int = 4,
        max_retries: int = 1,
        backoff_seconds: float = 0.5,
        backoff_multiplier: float = 2.0,
        max_backoff_seconds: float = 8.0,
        attempt_timeout_seconds: Optional[float] = None,
    ) -> Dict[str, Any]:
        source = self._resolve_source(source_name=source_name, provider=provider)
        if source is None:
            raise ValueError("No ASN source configured. Please import/register ASN source first.")

        concurrency = _sanitize_positive_int(concurrency, field="concurrency")
        max_retries = _sanitize_non_negative_int(max_retries, field="max_retries")
        if attempt_timeout_seconds is not None:
            _sanitize_positive_float(attempt_timeout_seconds, field="attempt_timeout_seconds")
        retry_config = RetryConfig(
            max_retries=max_retries,
            backoff_seconds=backoff_seconds,
            backoff_multiplier=backoff_multiplier,
            max_backoff_seconds=max_backoff_seconds,
        )

        lookup = self._build_lookup_for_source(source)
        assets = self.store.list_assets()

        summary = {
            "status": "ok",
            "operation": "batch_asn_enrich",
            "source": source,
            "label": batch_label,
            "started_at": utc_now_iso(),
            "total_assets": len(assets),
            "success": 0,
            "failed": 0,
            "skipped": 0,
            "details": [],
            "job_statuses": [],
            "config": {
                "concurrency": concurrency,
                "max_retries": max_retries,
                "backoff_seconds": backoff_seconds,
                "backoff_multiplier": backoff_multiplier,
                "max_backoff_seconds": max_backoff_seconds,
                "attempt_timeout_seconds": attempt_timeout_seconds,
            },
        }

        jobs: List[Tuple[int, Dict[str, Any], str]] = []
        for idx, asset in enumerate(assets):
            if asset.get("type") != "ip":
                summary["skipped"] += 1
                continue

            ip = asset.get("value")
            if not isinstance(ip, str):
                summary["failed"] += 1
                summary["details"].append(
                    {
                        "index": idx,
                        "asset_type": asset.get("type"),
                        "asset_value": asset.get("value"),
                        "status": "failed",
                        "reason": "invalid_ip_value",
                    }
                )
                continue

            try:
                ipaddress.ip_address(ip)
            except ValueError:
                summary["failed"] += 1
                summary["details"].append(
                    {
                        "index": idx,
                        "asset_type": "ip",
                        "asset_value": ip,
                        "status": "failed",
                        "reason": "invalid_ip_format",
                    }
                )
                continue

            if only_missing and asset.get("asn"):
                summary["skipped"] += 1
                continue

            jobs.append((idx, asset, ip))

        def _lookup_ip(ip_text: str) -> Optional[Dict[str, Any]]:
            return lookup.lookup(ip_text)

        with ThreadPoolExecutor(max_workers=concurrency) as executor:
            futures = {
                executor.submit(
                    _execute_with_retry,
                    lambda ip_text=ip: _lookup_ip(ip_text),
                    success_fn=lambda result: bool(result),
                    retry_config=retry_config,
                    attempt_timeout_seconds=attempt_timeout_seconds,
                    reason_fn=lambda result: "asn_not_found" if not result else "lookup_not_ok",
                ): (idx, asset, ip)
                for idx, asset, ip in jobs
            }

            for future in as_completed(futures):
                idx, asset, ip = futures[future]
                outcome = future.result()
                if outcome["ok"]:
                    asn_data = outcome.get("result")
                    if asn_data:
                        asset["asn"] = asn_data
                        asset["asn_updated_at"] = utc_now_iso()
                    summary["success"] += 1
                    summary["job_statuses"].append(
                        {
                            "index": idx,
                            "asset_type": "ip",
                            "asset_value": ip,
                            "status": "ok",
                            "attempts_used": outcome.get("attempts_used"),
                            "retries_used": outcome.get("retries_used"),
                            "final_status": outcome.get("final_status"),
                        }
                    )
                    continue

                summary["failed"] += 1
                summary["job_statuses"].append(
                    {
                        "index": idx,
                        "asset_type": "ip",
                        "asset_value": ip,
                        "status": "failed",
                        "attempts_used": outcome.get("attempts_used"),
                        "retries_used": outcome.get("retries_used"),
                        "final_status": outcome.get("final_status"),
                    }
                )
                summary["details"].append(
                    {
                        "index": idx,
                        "asset_type": "ip",
                        "asset_value": ip,
                        "status": "failed",
                        "reason": outcome.get("reason") or "retry_exhausted",
                        "attempts_used": outcome.get("attempts_used"),
                        "retries_used": outcome.get("retries_used"),
                        "attempts": outcome.get("attempts"),
                        "final_status": outcome.get("final_status"),
                    }
                )

        self.store.save_assets(assets)
        summary["finished_at"] = utc_now_iso()
        summary["attempt_summary"] = {
            "total_jobs": len(jobs),
            "success": summary["success"],
            "failed": summary["failed"],
            "skipped": summary["skipped"],
        }
        self.store.add_batch_run(summary)
        return summary

    def _build_lookup_for_source(self, source: Dict[str, Any]):
        kind = source.get("kind")
        source_name = source.get("name", "unnamed")
        if kind == self.MAXMIND_WEB_KIND:
            return MaxMindWebAsnLookup.from_env(source_name=source_name)
        return build_lookup(kind, Path(source["path"]), source_name=source_name)

    def _resolve_source(
        self,
        source_name: Optional[str],
        provider: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        normalized_provider = self._normalize_provider(provider)

        if source_name:
            source = self.store.get_asn_source(source_name)
            if source is None:
                raise ValueError(f"ASN source not found: {source_name}")
            if normalized_provider and source.get("kind") != normalized_provider:
                raise ValueError(
                    f"ASN source/provider mismatch: source={source_name}, "
                    f"source.kind={source.get('kind')}, provider={normalized_provider}"
                )
            return source

        sources = self.store.get_asn_sources()
        if not sources:
            return None

        if normalized_provider:
            for source in reversed(sources):
                if source.get("kind") == normalized_provider:
                    return source
            return None

        return sources[-1]

    def _normalize_provider(self, provider: Optional[str]) -> Optional[str]:
        if not provider:
            return None

        normalized = provider.strip().lower().replace("-", "_")
        mapping = {
            "csv": "csv",
            "mmdb": "mmdb",
            "maxmind": self.MAXMIND_WEB_KIND,
            "maxmind_web": self.MAXMIND_WEB_KIND,
            "maxmindweb": self.MAXMIND_WEB_KIND,
        }

        if normalized not in mapping:
            raise ValueError(f"Unsupported ASN provider: {provider}")
        return mapping[normalized]


class PassiveEnrichmentService:
    LOCAL_CLUE_FILE_KIND = "local_clue_file"
    CT_LOG_KIND = "ct_log"

    def __init__(self, store: AssetStore) -> None:
        self.store = store

    def register_local_clue_source(self, path: Path, *, name: Optional[str] = None) -> Dict[str, Any]:
        source_path = path.resolve()
        source_name = name or f"local-clue:{source_path.stem}"

        src = LocalClueFileSource(source_name=source_name, path=source_path)
        preview = src.preview()

        source = {
            "name": source_name,
            "kind": self.LOCAL_CLUE_FILE_KIND,
            "path": str(source_path),
            "policy": {
                "mode": "passive_only",
                "unauthorized_third_party_scan": False,
                "active_scan": False,
            },
            "meta": {
                "kind": self.LOCAL_CLUE_FILE_KIND,
                "record_count": preview.record_count,
                "ip_count": preview.ip_count,
                "format": "json",
            },
        }
        return self.store.register_passive_source(source)

    def register_ct_log_source(
        self,
        *,
        name: Optional[str] = None,
        provider: str = "crt.sh",
        timeout_seconds: float = 10.0,
        max_results: int = 200,
        wildcard_query: bool = True,
    ) -> Dict[str, Any]:
        normalized_provider = provider.strip().lower()
        if normalized_provider != "crt.sh":
            raise ValueError(f"Unsupported CT log provider: {provider}")

        source_name = name or "ct-log:crtsh"
        src = CtLogCrtShSource(
            source_name=source_name,
            timeout_seconds=timeout_seconds,
            max_results=max_results,
            wildcard_query=wildcard_query,
        )
        preview = src.preview()

        source = {
            "name": source_name,
            "kind": self.CT_LOG_KIND,
            "path": "https://crt.sh/?q=<query>&output=json",
            "policy": {
                "mode": "passive_only",
                "unauthorized_third_party_scan": False,
                "active_scan": False,
            },
            "meta": {
                "kind": self.CT_LOG_KIND,
                "provider": preview.provider,
                "timeout_seconds": float(timeout_seconds),
                "max_results": int(max_results),
                "wildcard_query": bool(wildcard_query),
                "public_data_only": True,
                "note": "仅用于公开 CT 线索聚合，不代表 IP 实时绑定关系。",
            },
        }
        return self.store.register_passive_source(source)

    def list_sources(self) -> List[Dict[str, Any]]:
        supported = {self.LOCAL_CLUE_FILE_KIND, self.CT_LOG_KIND}
        return [s for s in self.store.get_passive_sources() if s.get("kind") in supported]

    def enrich_ip(
        self,
        ip: str,
        *,
        source_name: Optional[str] = None,
        seed_domains: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        ipaddress.ip_address(ip)
        source = self._resolve_source(source_name=source_name)
        if source is None:
            raise ValueError("No passive enrichment source configured. Please import passive source first.")

        normalized_seed_domains = self._normalize_seed_domains(seed_domains or [])
        records = self._discover_with_source(source, ip, seed_domains=normalized_seed_domains)

        return {
            "status": "ok",
            "operation": "passive_enrich_ip",
            "target": {"type": "ip", "value": ip},
            "policy": {
                "mode": "passive_only",
                "unauthorized_third_party_scan": False,
                "active_scan": False,
            },
            "source": {
                "name": source.get("name"),
                "kind": source.get("kind"),
                "path": source.get("path"),
            },
            "query_context": {
                "seed_domains": normalized_seed_domains,
                "seed_domain_count": len(normalized_seed_domains),
            },
            "record_count": len(records),
            "records": records,
            "generated_at": utc_now_iso(),
        }

    def _resolve_source(self, *, source_name: Optional[str]) -> Optional[Dict[str, Any]]:
        sources = self.list_sources()
        if not sources:
            return None

        if source_name:
            for s in sources:
                if s.get("name") == source_name:
                    return s
            raise ValueError(f"Passive enrichment source not found: {source_name}")

        return sources[-1]

    def _discover_with_source(self, source: Dict[str, Any], ip: str, *, seed_domains: List[str]) -> List[Dict[str, Any]]:
        kind = source.get("kind")
        if kind == self.LOCAL_CLUE_FILE_KIND:
            src = LocalClueFileSource(
                source_name=str(source.get("name") or "local-clue"),
                path=Path(str(source.get("path") or "")),
            )
            return src.discover_ip(ip)

        if kind == self.CT_LOG_KIND:
            meta = source.get("meta") if isinstance(source.get("meta"), dict) else {}
            src = CtLogCrtShSource(
                source_name=str(source.get("name") or "ct-log:crtsh"),
                timeout_seconds=float(meta.get("timeout_seconds") or 10.0),
                max_results=int(meta.get("max_results") or 200),
                wildcard_query=bool(meta.get("wildcard_query", True)),
            )
            return src.discover_ip(ip, seed_domains=seed_domains)

        raise ValueError(f"Unsupported passive enrichment source kind: {kind}")

    def _normalize_seed_domains(self, values: List[str]) -> List[str]:
        result: List[str] = []
        for item in values:
            val = str(item or "").strip().lower().rstrip(".")
            if val.startswith("*."):
                val = val[2:]
            if not val:
                continue
            if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]", val):
                continue
            if "." not in val:
                continue
            if val not in result:
                result.append(val)
        return result[:20]


class ProbeService:
    def __init__(self, store: AssetStore) -> None:
        self.store = store

    def _execute_probe(self, *, kind: str, target: Dict[str, Any], save: bool, fn, **kwargs) -> Dict[str, Any]:  # noqa: ANN001
        try:
            result = fn(**kwargs)
        except Exception as exc:  # noqa: BLE001
            result = {
                "kind": kind,
                "target": target,
                "status": "error",
                "error": str(exc),
                "checked_at": utc_now_iso(),
            }

        if save:
            self.store.add_probe(result)
        return result

    def dns(self, domain: str, timeout: float = 6.0, save: bool = True) -> Dict[str, Any]:
        target = {"type": "domain", "value": domain}
        return self._execute_probe(
            kind="dns",
            target=target,
            save=save,
            fn=probe_dns_resolution,
            domain=domain,
            timeout=timeout,
        )

    def ptr(self, ip: str, timeout: float = 6.0, save: bool = True) -> Dict[str, Any]:
        target = {"type": "ip", "value": ip}
        return self._execute_probe(
            kind="ptr",
            target=target,
            save=save,
            fn=probe_ptr,
            ip=ip,
            timeout=timeout,
        )

    def http(
        self,
        host: str,
        *,
        port: Optional[int] = None,
        path: str = "/",
        https: bool = False,
        host_header: Optional[str] = None,
        timeout: float = 8.0,
        save: bool = True,
    ) -> Dict[str, Any]:
        try:
            ipaddress.ip_address(host)
            target_type = "ip"
        except ValueError:
            target_type = "domain"
        target = {"type": target_type, "value": host}
        return self._execute_probe(
            kind="http",
            target=target,
            save=save,
            fn=probe_http_endpoint,
            host=host,
            port=port,
            path=path,
            https=https,
            host_header=host_header,
            timeout=timeout,
        )

    def https_proxy(
        self,
        proxy_host: str,
        proxy_port: int,
        *,
        target_host: str,
        target_port: int = 443,
        timeout: float = 10.0,
        check_exit_ip: bool = True,
        exit_ip_url: str = "http://api.ipify.org/",
        save: bool = True,
    ) -> Dict[str, Any]:
        target = {"type": "proxy_endpoint", "value": f"{proxy_host}:{proxy_port}"}
        return self._execute_probe(
            kind="https_proxy",
            target=target,
            save=save,
            fn=probe_https_proxy,
            proxy_host=proxy_host,
            proxy_port=proxy_port,
            target_host=target_host,
            target_port=target_port,
            timeout=timeout,
            check_exit_ip=check_exit_ip,
            exit_ip_url=exit_ip_url,
        )

    def list_results(self) -> List[Dict[str, Any]]:
        return self.store.list_probes()

    def run_batch(
        self,
        *,
        kinds: List[str],
        timeout_dns: float = 6.0,
        timeout_ptr: float = 6.0,
        timeout_http: float = 8.0,
        timeout_proxy: float = 10.0,
        http_path: str = "/",
        https_for_http: bool = True,
        proxy_target_host: str = "example.com",
        proxy_target_port: int = 443,
        save_each_probe: bool = True,
        batch_label: Optional[str] = None,
        concurrency: int = 4,
        max_retries: int = 1,
        backoff_seconds: float = 0.5,
        backoff_multiplier: float = 2.0,
        max_backoff_seconds: float = 8.0,
        attempt_timeout_seconds: Optional[float] = None,
    ) -> Dict[str, Any]:
        enabled = set(kinds)
        supported = {"dns", "ptr", "http", "https-proxy"}
        unknown = sorted(enabled - supported)
        if unknown:
            raise ValueError(f"Unsupported probe kinds: {', '.join(unknown)}")

        concurrency = _sanitize_positive_int(concurrency, field="concurrency")
        max_retries = _sanitize_non_negative_int(max_retries, field="max_retries")
        if attempt_timeout_seconds is not None:
            _sanitize_positive_float(attempt_timeout_seconds, field="attempt_timeout_seconds")
        retry_config = RetryConfig(
            max_retries=max_retries,
            backoff_seconds=backoff_seconds,
            backoff_multiplier=backoff_multiplier,
            max_backoff_seconds=max_backoff_seconds,
        )

        assets = self.store.list_assets()
        summary = {
            "status": "ok",
            "operation": "batch_probe",
            "label": batch_label,
            "requested_kinds": sorted(enabled),
            "started_at": utc_now_iso(),
            "total_assets": len(assets),
            "success": 0,
            "failed": 0,
            "skipped": 0,
            "details": [],
            "job_statuses": [],
            "config": {
                "concurrency": concurrency,
                "max_retries": max_retries,
                "backoff_seconds": backoff_seconds,
                "backoff_multiplier": backoff_multiplier,
                "max_backoff_seconds": max_backoff_seconds,
                "attempt_timeout_seconds": attempt_timeout_seconds,
            },
        }

        jobs: List[Dict[str, Any]] = []

        for idx, asset in enumerate(assets):
            asset_type = asset.get("type")
            asset_value = asset.get("value")
            if not isinstance(asset_value, str):
                summary["skipped"] += 1
                continue

            run_plan: List[Tuple[str, Dict[str, Any]]] = []

            if asset_type == "domain":
                if "dns" in enabled:
                    run_plan.append(("dns", {"domain": asset_value, "timeout": timeout_dns, "save": save_each_probe}))
                if "http" in enabled:
                    run_plan.append(
                        (
                            "http",
                            {
                                "host": asset_value,
                                "https": https_for_http,
                                "path": http_path,
                                "timeout": timeout_http,
                                "save": save_each_probe,
                            },
                        )
                    )
            elif asset_type == "ip":
                if "ptr" in enabled:
                    run_plan.append(("ptr", {"ip": asset_value, "timeout": timeout_ptr, "save": save_each_probe}))
                if "http" in enabled:
                    run_plan.append(
                        (
                            "http",
                            {
                                "host": asset_value,
                                "https": https_for_http,
                                "path": http_path,
                                "timeout": timeout_http,
                                "save": save_each_probe,
                            },
                        )
                    )
            elif asset_type == "proxy_endpoint":
                if "https-proxy" in enabled:
                    try:
                        proxy_host, proxy_port = _parse_proxy_endpoint(asset_value)
                    except ValueError as exc:
                        summary["failed"] += 1
                        summary["details"].append(
                            {
                                "index": idx,
                                "asset_type": asset_type,
                                "asset_value": asset_value,
                                "probe": "https-proxy",
                                "status": "failed",
                                "reason": str(exc),
                            }
                        )
                        continue
                    run_plan.append(
                        (
                            "https-proxy",
                            {
                                "proxy_host": proxy_host,
                                "proxy_port": proxy_port,
                                "target_host": asset.get("default_target_host") or proxy_target_host,
                                "target_port": int(asset.get("default_target_port") or proxy_target_port),
                                "timeout": timeout_proxy,
                                "save": save_each_probe,
                            },
                        )
                    )

            if not run_plan:
                summary["skipped"] += 1
                continue

            for probe_kind, kwargs in run_plan:
                jobs.append(
                    {
                        "index": idx,
                        "asset_type": asset_type,
                        "asset_value": asset_value,
                        "probe": probe_kind,
                        "kwargs": kwargs,
                    }
                )

        def _run_probe(job: Dict[str, Any]) -> Dict[str, Any]:
            probe_kind = job["probe"]
            kwargs = job["kwargs"]
            if probe_kind == "dns":
                return self.dns(**kwargs)
            if probe_kind == "ptr":
                return self.ptr(**kwargs)
            if probe_kind == "http":
                return self.http(**kwargs)
            return self.https_proxy(**kwargs)

        with ThreadPoolExecutor(max_workers=concurrency) as executor:
            futures = {
                executor.submit(
                    _execute_with_retry,
                    lambda item=job: _run_probe(item),
                    success_fn=lambda result: isinstance(result, dict) and result.get("status") == "ok",
                    retry_config=retry_config,
                    attempt_timeout_seconds=attempt_timeout_seconds,
                    reason_fn=lambda result: (
                        (result.get("error") if isinstance(result, dict) else None)
                        or (result.get("connect", {}).get("reason") if isinstance(result, dict) else None)
                        or "probe_not_ok"
                    ),
                ): job
                for job in jobs
            }

            for future in as_completed(futures):
                job = futures[future]
                outcome = future.result()

                if outcome["ok"]:
                    summary["success"] += 1
                    summary["job_statuses"].append(
                        {
                            "index": job["index"],
                            "asset_type": job["asset_type"],
                            "asset_value": job["asset_value"],
                            "probe": job["probe"],
                            "status": "ok",
                            "attempts_used": outcome.get("attempts_used"),
                            "retries_used": outcome.get("retries_used"),
                            "final_status": outcome.get("final_status"),
                        }
                    )
                    continue

                summary["failed"] += 1
                summary["job_statuses"].append(
                    {
                        "index": job["index"],
                        "asset_type": job["asset_type"],
                        "asset_value": job["asset_value"],
                        "probe": job["probe"],
                        "status": "failed",
                        "attempts_used": outcome.get("attempts_used"),
                        "retries_used": outcome.get("retries_used"),
                        "final_status": outcome.get("final_status"),
                    }
                )
                summary["details"].append(
                    {
                        "index": job["index"],
                        "asset_type": job["asset_type"],
                        "asset_value": job["asset_value"],
                        "probe": job["probe"],
                        "status": "failed",
                        "reason": outcome.get("reason") or "retry_exhausted",
                        "attempts_used": outcome.get("attempts_used"),
                        "retries_used": outcome.get("retries_used"),
                        "attempts": outcome.get("attempts"),
                        "final_status": outcome.get("final_status"),
                    }
                )

        summary["finished_at"] = utc_now_iso()
        summary["attempt_summary"] = {
            "total_jobs": len(jobs),
            "success": summary["success"],
            "failed": summary["failed"],
            "skipped": summary["skipped"],
        }
        self.store.add_batch_run(summary)
        return summary


class DomainDiscoveryService:
    """Passive-only domain reverse discovery from existing local clues."""

    DEFAULT_PRIVATE_SUFFIXES = [
        "localhost",
        "local",
        "localdomain",
        "lan",
        "internal",
        "intranet",
        "home.arpa",
        "test",
        "invalid",
        "example",
    ]
    DEFAULT_SOURCE_KIND_ADJUSTMENTS = {
        "ptr": 0.08,
        "ptr_alias": 0.05,
        "tls_san": 0.06,
        "tls_cn": 0.03,
        "sni_observed": 0.02,
        "passive_enrichment_local_clue": 0.12,
        "passive_enrichment_ct_log": 0.09,
        "http_title_fingerprint": -0.1,
        "http_server_header": -0.12,
        "http_header_location": -0.08,
        "http_header_via": -0.08,
        "http_header_x-powered-by": -0.08,
        "domain_dns_a_aaaa": 0.1,
        "domain_tls_name_covered": 0.12,
        "domain_sni_cert_hit": 0.1,
        "domain_http_probe": 0.04,
    }
    DEFAULT_NOISE_PATTERNS = [
        "nginx",
        "apache",
        "openresty",
        "iis",
        "tomcat",
        "traefik",
        "cloudflare",
        "caddy",
        "default",
        "welcome",
    ]
    AUTO_STATUS_LABELS = {
        "confirmed": "已确认",
        "high_suspect": "高疑似",
        "manual_review": "待人工确认",
    }
    HUMAN_STATUS_LABELS = {
        "confirmed": "人工确认",
        "rejected": "人工驳回",
        "ignored": "人工忽略",
        "needs_review": "待人工处理",
    }
    ALLOWED_HUMAN_STATUSES = set(HUMAN_STATUS_LABELS.keys())

    def __init__(self, store: AssetStore, asn_service: AsnService) -> None:
        self.store = store
        self.asn_service = asn_service

    def generate_for_ip(
        self,
        ip: str,
        *,
        source_name: Optional[str] = None,
        provider: Optional[str] = None,
        label: Optional[str] = None,
        rules_path: Optional[Path] = None,
        explain_limit: int = 12,
        seed_domains: Optional[List[str]] = None,
        external_candidates: Optional[List[Dict[str, Any]]] = None,
        analyze_context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        ipaddress.ip_address(ip)

        assets = self.store.list_assets()
        probes = self.store.list_probes()

        ip_assets = [a for a in assets if a.get("type") == "ip" and a.get("value") == ip]
        ptr_probes = [
            p
            for p in probes
            if p.get("kind") == "ptr"
            and isinstance(p.get("target"), dict)
            and p.get("target", {}).get("type") == "ip"
            and p.get("target", {}).get("value") == ip
            and p.get("status") == "ok"
        ]
        http_probes = [
            p
            for p in probes
            if p.get("kind") == "http"
            and isinstance(p.get("target"), dict)
            and p.get("target", {}).get("type") == "ip"
            and p.get("target", {}).get("value") == ip
            and p.get("status") == "ok"
        ]
        dns_probes = [
            p
            for p in probes
            if p.get("kind") == "dns"
            and isinstance(p.get("target"), dict)
            and p.get("target", {}).get("type") == "domain"
            and p.get("status") == "ok"
        ]

        asn_context = self._build_asn_context(ip, ip_assets, source_name=source_name, provider=provider)
        ip_segment_context = self._build_ip_segment_context(ip, asn_context)
        tls_sni_context = self._build_tls_sni_context(ip_assets)
        ptr_context = self._build_ptr_context(ptr_probes)
        http_context = self._build_http_context(http_probes)
        dns_context = self._build_dns_context(ip, dns_probes)
        passive_seed_domains = self._derive_passive_seed_domains(
            ip_assets,
            ptr_context,
            manual_seed_domains=seed_domains or [],
        )
        passive_enrichment_context = self._build_passive_enrichment_context(ip, seed_domains=passive_seed_domains)

        candidate_index: Dict[str, Dict[str, Any]] = {}

        for ptr_item in ptr_context["records"]:
            hostname = ptr_item.get("hostname")
            if isinstance(hostname, str):
                self._add_candidate(
                    candidate_index,
                    domain=hostname,
                    ip=ip,
                    source_kind="ptr",
                    source_data={"hostname": hostname, "checked_at": ptr_item.get("checked_at")},
                    reason=f"PTR 反向解析命中 hostname={hostname}",
                    base_confidence=0.88,
                )

            for alias in ptr_item.get("aliases", []):
                if isinstance(alias, str):
                    self._add_candidate(
                        candidate_index,
                        domain=alias,
                        ip=ip,
                        source_kind="ptr_alias",
                        source_data={"alias": alias, "checked_at": ptr_item.get("checked_at")},
                        reason=f"PTR 别名命中 alias={alias}",
                        base_confidence=0.78,
                    )

        for dns_item in dns_context["records"]:
            domain = dns_item.get("domain")
            if isinstance(domain, str):
                self._add_candidate(
                    candidate_index,
                    domain=domain,
                    ip=ip,
                    source_kind="domain_dns_a_aaaa",
                    source_data={
                        "domain": domain,
                        "matched_ips": dns_item.get("matched_ips") or [],
                        "records": dns_item.get("records") or [],
                        "checked_at": dns_item.get("checked_at"),
                    },
                    reason=f"DNS A/AAAA 解析命中目标 IP: {domain} -> {ip}",
                    base_confidence=0.84,
                )

        for tls_item in tls_sni_context["records"]:
            cn = tls_item.get("subject_cn")
            if isinstance(cn, str):
                self._add_candidate(
                    candidate_index,
                    domain=cn,
                    ip=ip,
                    source_kind="tls_cn",
                    source_data={"subject_cn": cn, "checked_at": tls_item.get("checked_at")},
                    reason=f"TLS 证书 CN 命中 {cn}",
                    base_confidence=0.68,
                )

            for san in tls_item.get("san_dns", []):
                if isinstance(san, str):
                    self._add_candidate(
                        candidate_index,
                        domain=san,
                        ip=ip,
                        source_kind="tls_san",
                        source_data={"san_dns": san, "checked_at": tls_item.get("checked_at")},
                        reason=f"TLS 证书 SAN 命中 {san}",
                        base_confidence=0.76,
                    )

            sni = tls_item.get("sni")
            if isinstance(sni, str):
                self._add_candidate(
                    candidate_index,
                    domain=sni,
                    ip=ip,
                    source_kind="sni_observed",
                    source_data={"sni": sni, "checked_at": tls_item.get("checked_at")},
                    reason=f"资产侧记录 SNI={sni}",
                    base_confidence=0.58,
                )

        for http_item in http_context["records"]:
            title = http_item.get("title") or ""
            server_header = http_item.get("server_header") or ""
            headers = http_item.get("response_headers") if isinstance(http_item.get("response_headers"), dict) else {}

            for domain in self._extract_domains_from_text(title):
                self._add_candidate(
                    candidate_index,
                    domain=domain,
                    ip=ip,
                    source_kind="http_title_fingerprint",
                    source_data={
                        "title": title,
                        "fingerprint": http_item.get("default_page_fingerprint"),
                        "checked_at": http_item.get("checked_at"),
                    },
                    reason=f"HTTP 默认页标题疑似包含域名: {domain}",
                    base_confidence=0.42,
                )

            for domain in self._extract_domains_from_text(server_header):
                self._add_candidate(
                    candidate_index,
                    domain=domain,
                    ip=ip,
                    source_kind="http_server_header",
                    source_data={"server_header": server_header, "checked_at": http_item.get("checked_at")},
                    reason=f"Server 头疑似包含域名: {domain}",
                    base_confidence=0.34,
                )

            for hk in ("location", "via", "x-powered-by"):
                hv = headers.get(hk)
                if not isinstance(hv, str):
                    continue
                for domain in self._extract_domains_from_text(hv):
                    self._add_candidate(
                        candidate_index,
                        domain=domain,
                        ip=ip,
                        source_kind=f"http_header_{hk}",
                        source_data={"header": hk, "value": hv, "checked_at": http_item.get("checked_at")},
                        reason=f"HTTP 头 {hk} 包含疑似域名: {domain}",
                        base_confidence=0.36,
                    )

        for passive_item in passive_enrichment_context["records"]:
            domain = passive_item.get("domain")
            if not isinstance(domain, str):
                continue

            self._add_candidate(
                candidate_index,
                domain=domain,
                ip=ip,
                source_kind=str(passive_item.get("source_kind") or "passive_enrichment"),
                source_data={
                    "source": passive_item.get("source"),
                    "reason": passive_item.get("reason"),
                    "evidence": passive_item.get("evidence") if isinstance(passive_item.get("evidence"), dict) else {},
                    "passive_only": True,
                },
                reason=str(passive_item.get("reason") or f"被动增强源命中 {domain}"),
                base_confidence=float(passive_item.get("confidence") or 0.72),
            )

        for ext in external_candidates or []:
            if not isinstance(ext, dict):
                continue
            domain = ext.get("domain")
            if not isinstance(domain, str):
                continue
            source_kind = str(ext.get("source_kind") or "external_signal")
            reason = str(ext.get("reason") or f"外部信号命中 {domain}")
            base_conf = float(ext.get("base_confidence") or 0.65)
            source_data = ext.get("source_data") if isinstance(ext.get("source_data"), dict) else {}
            self._add_candidate(
                candidate_index,
                domain=domain,
                ip=ip,
                source_kind=source_kind,
                source_data=source_data,
                reason=reason,
                base_confidence=base_conf,
            )

        base_candidates = [self._finalize_candidate(c) for c in candidate_index.values()]
        rules = self._load_discovery_rules(rules_path)
        candidates, filter_summary = self._apply_filter_and_scoring(base_candidates, rules)
        candidate_count_before_filter = len(base_candidates)
        candidates = sorted(
            candidates,
            key=lambda x: (
                1 if x.get("status") == "kept" else 0,
                x.get("confidence", {}).get("score", 0),
            ),
            reverse=True,
        )

        kept_candidates = [c for c in candidates if c.get("status") == "kept"]
        latest_rule_version = self._latest_rule_version_meta()

        discovery = {
            "status": "ok",
            "operation": "domain_reverse_discovery",
            "label": label,
            "target": {"type": "ip", "value": ip},
            "policy": {
                "mode": "passive_only",
                "unauthorized_third_party_scan": False,
                "allowed_inputs": [
                    "local_store",
                    "existing_probe_data",
                    "configured_public_data_source",
                    "configured_passive_enrichment_source",
                ],
            },
            "contexts": {
                "ptr": ptr_context,
                "http": http_context,
                "dns": dns_context,
                "tls_sni": tls_sni_context,
                "passive_enrichment": passive_enrichment_context,
                "asn": asn_context,
                "ip_segment": ip_segment_context,
                "analyze_input": analyze_context if isinstance(analyze_context, dict) else {},
                "filtering": {
                    "rules_path": str(rules_path.resolve()) if rules_path else None,
                    "active_rule_version": latest_rule_version,
                    "rules": rules,
                },
            },
            "candidates": candidates,
            "summary": {
                "candidate_count_before_filter": candidate_count_before_filter,
                "candidate_count_after_filter": len(kept_candidates),
                "filtered_out": candidate_count_before_filter - len(kept_candidates),
                "high_confidence": len([c for c in kept_candidates if c.get("confidence", {}).get("score", 0) >= 0.75]),
                "medium_confidence": len(
                    [c for c in kept_candidates if 0.45 <= c.get("confidence", {}).get("score", 0) < 0.75]
                ),
                "low_confidence": len([c for c in kept_candidates if c.get("confidence", {}).get("score", 0) < 0.45]),
                "filter": filter_summary,
            },
            "generated_at": utc_now_iso(),
        }

        discovery["explain"] = self._compress_discovery_explain(
            discovery,
            only_kept=False,
            max_candidates=explain_limit,
        )

        self.store.add_discovery(discovery)
        return discovery

    def list_discoveries(self, *, ip: Optional[str] = None) -> List[Dict[str, Any]]:
        items = self.store.list_discoveries()
        if not ip:
            return items
        return [
            item
            for item in items
            if isinstance(item.get("target"), dict)
            and item.get("target", {}).get("type") == "ip"
            and item.get("target", {}).get("value") == ip
        ]

    def list_discovery_explain(
        self,
        *,
        ip: Optional[str] = None,
        only_kept: bool = False,
        max_candidates: int = 12,
    ) -> List[Dict[str, Any]]:
        items = self.list_discoveries(ip=ip)
        return [
            self._compress_discovery_explain(item, only_kept=only_kept, max_candidates=max_candidates)
            for item in items
        ]

    def reconcile_candidates_for_ip(
        self,
        ip: str,
        *,
        label: Optional[str] = None,
        refresh_discovery: bool = False,
        only_kept: bool = True,
        seed_domains: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        ipaddress.ip_address(ip)

        latest = self._latest_discovery_by_ip(ip)
        if refresh_discovery or latest is None:
            latest = self.generate_for_ip(
                ip,
                label=label,
                seed_domains=seed_domains,
            )

        candidates = latest.get("candidates") if isinstance(latest, dict) else []
        if not isinstance(candidates, list):
            candidates = []
        if only_kept:
            candidates = [x for x in candidates if isinstance(x, dict) and x.get("status") == "kept"]

        assets = self.store.list_assets()
        domain_assets = [a for a in assets if a.get("type") == "domain"]
        ip_assets = [a for a in assets if a.get("type") == "ip"]
        proxy_assets = [a for a in assets if a.get("type") == "proxy_endpoint"]

        items: List[Dict[str, Any]] = []
        auto_summary = {
            "confirmed": 0,
            "high_suspect": 0,
            "manual_review": 0,
        }
        human_summary = {
            "confirmed": 0,
            "rejected": 0,
            "ignored": 0,
            "needs_review": 0,
        }

        for candidate in candidates:
            domain = str(candidate.get("candidate") or "").strip().lower()
            if not domain:
                continue

            matched_assets: List[Dict[str, Any]] = []
            reasons: List[str] = []
            evidence_sources: List[Dict[str, Any]] = []
            signal_bonus = 0.0

            exact_domain_assets = [a for a in domain_assets if str(a.get("value") or "").strip().lower() == domain]
            for asset in exact_domain_assets:
                matched_assets.append(self._asset_ref(asset))
            if exact_domain_assets:
                reasons.append("候选域名与已登记 domain 资产完全一致")
                signal_bonus += 0.45

            same_root_domain_assets = [
                a
                for a in domain_assets
                if self._is_same_root_domain(domain, str(a.get("value") or "").strip().lower())
                and str(a.get("value") or "").strip().lower() != domain
            ]
            if same_root_domain_assets:
                matched_assets.extend(self._asset_ref(a) for a in same_root_domain_assets[:5])
                reasons.append("候选域名与已有 domain 资产同根域")
                signal_bonus += 0.08

            ip_asset_matches = [a for a in ip_assets if str(a.get("value") or "").strip() == ip]
            for asset in ip_asset_matches:
                matched_assets.append(self._asset_ref(asset))
            if ip_asset_matches:
                reasons.append("目标 IP 已存在于资产库")
                signal_bonus += 0.1

            proxy_target_matches = [
                a
                for a in proxy_assets
                if str(a.get("default_target_host") or "").strip().lower() == domain
            ]
            for asset in proxy_target_matches:
                matched_assets.append(self._asset_ref(asset))
            if proxy_target_matches:
                reasons.append("proxy_endpoint 默认目标域名与候选一致")
                signal_bonus += 0.2

            signals = []
            confidence = candidate.get("confidence") if isinstance(candidate.get("confidence"), dict) else {}
            for sig in confidence.get("signals", []) if isinstance(confidence.get("signals"), list) else []:
                if isinstance(sig, dict):
                    signals.append(str(sig.get("source_kind") or ""))

            strong_kinds = {"ptr", "tls_san", "passive_enrichment_local_clue", "passive_enrichment_ct_log"}
            matched_strong = sorted([x for x in set(signals) if x in strong_kinds])
            if matched_strong:
                reasons.append(f"候选具备强信号来源: {', '.join(matched_strong)}")
                signal_bonus += 0.12

            for src in candidate.get("sources", []) if isinstance(candidate.get("sources"), list) else []:
                if not isinstance(src, dict):
                    continue
                evidence_sources.append(
                    {
                        "kind": src.get("kind"),
                        "reason": src.get("reason"),
                        "data": src.get("data") if isinstance(src.get("data"), dict) else {},
                    }
                )

            base_score = float(confidence.get("score") or 0.0)
            merged_score = max(min(base_score + signal_bonus, 0.99), 0.01)

            if exact_domain_assets:
                auto_status = "confirmed"
            elif merged_score >= 0.72:
                auto_status = "high_suspect"
            else:
                auto_status = "manual_review"
            auto_status_label = self.AUTO_STATUS_LABELS.get(auto_status, auto_status)
            auto_summary[auto_status] += 1

            human_status = "needs_review"
            human_status_label = self.HUMAN_STATUS_LABELS[human_status]
            human_summary[human_status] += 1

            items.append(
                {
                    "candidate": domain,
                    "status": auto_status,
                    "status_label": auto_status_label,
                    "auto_status": auto_status,
                    "auto_status_label": auto_status_label,
                    "human_status": human_status,
                    "human_status_label": human_status_label,
                    "human_review": {
                        "status": human_status,
                        "status_label": human_status_label,
                        "reason": None,
                        "source": "system:initial",
                        "updated_at": utc_now_iso(),
                        "updated_by": None,
                        "history": [],
                    },
                    "feedback": {
                        "applied": False,
                        "last_feedback_id": None,
                        "last_applied_at": None,
                        "history": [],
                    },
                    "confidence": {
                        "candidate_score": round(base_score, 3),
                        "merged_score": round(merged_score, 3),
                        "delta": round(signal_bonus, 3),
                    },
                    "matching": {
                        "reasons": reasons,
                        "matched_assets": self._dedupe_asset_refs(matched_assets),
                    },
                    "evidence": {
                        "sources": evidence_sources,
                        "signal_kinds": sorted(set(signals)),
                    },
                }
            )

        items = sorted(items, key=lambda x: (x.get("auto_status") != "confirmed", -(x.get("confidence", {}).get("merged_score") or 0.0)))

        reconciliation_id = f"reconcile-{int(time.time() * 1000)}-{ip.replace(':', '_')}"
        summary = {
            "total": len(items),
            "confirmed": auto_summary["confirmed"],
            "high_suspect": auto_summary["high_suspect"],
            "manual_review": auto_summary["manual_review"],
            "auto": {
                "confirmed": auto_summary["confirmed"],
                "high_suspect": auto_summary["high_suspect"],
                "manual_review": auto_summary["manual_review"],
            },
            "human": {
                "confirmed": human_summary["confirmed"],
                "rejected": human_summary["rejected"],
                "ignored": human_summary["ignored"],
                "needs_review": human_summary["needs_review"],
            },
            "pending_human_review": human_summary["needs_review"],
            "feedback": {
                "applied": 0,
                "pending": len(items),
            },
        }

        reconciliation = {
            "id": reconciliation_id,
            "status": "ok",
            "operation": "candidate_reconciliation",
            "label": label,
            "target": {"type": "ip", "value": ip},
            "policy": {"mode": "passive_only"},
            "source_discovery_generated_at": latest.get("generated_at") if isinstance(latest, dict) else None,
            "summary": summary,
            "items": items,
            "explain": {
                "target": {"type": "ip", "value": ip},
                "summary": summary,
                "preview": items[:20],
            },
            "generated_at": utc_now_iso(),
        }

        self.store.add_reconciliation(reconciliation)
        return reconciliation

    def apply_reconciliation_human_status(
        self,
        *,
        ip: str,
        candidate: str,
        human_status: str,
        reason: str,
        source: str,
        reconciliation_id: Optional[str] = None,
        actor: Optional[str] = None,
    ) -> Dict[str, Any]:
        ipaddress.ip_address(ip)
        normalized_candidate = self._normalize_domain(candidate)
        if not normalized_candidate:
            raise ValueError(f"invalid candidate domain: {candidate}")

        status = str(human_status or "").strip().lower().replace("-", "_")
        if status not in self.ALLOWED_HUMAN_STATUSES:
            raise ValueError(
                "unsupported human_status: "
                f"{human_status}, expected one of {sorted(self.ALLOWED_HUMAN_STATUSES)}"
            )

        reason_text = str(reason or "").strip()
        if not reason_text:
            raise ValueError("reason is required")
        source_text = str(source or "").strip() or "manual"

        rows, target_idx, target_entry, item_idx, item = self._locate_reconciliation_item(
            ip=ip,
            candidate=normalized_candidate,
            reconciliation_id=reconciliation_id,
        )

        now = utc_now_iso()
        review = item.get("human_review") if isinstance(item.get("human_review"), dict) else {}
        prev_status = str(review.get("status") or item.get("human_status") or "needs_review")

        history = review.get("history") if isinstance(review.get("history"), list) else []
        history.append(
            {
                "status": status,
                "status_label": self.HUMAN_STATUS_LABELS[status],
                "reason": reason_text,
                "source": source_text,
                "updated_at": now,
                "updated_by": actor,
                "previous_status": prev_status,
            }
        )

        review.update(
            {
                "status": status,
                "status_label": self.HUMAN_STATUS_LABELS[status],
                "reason": reason_text,
                "source": source_text,
                "updated_at": now,
                "updated_by": actor,
                "history": history,
            }
        )
        item["human_review"] = review
        item["human_status"] = status
        item["human_status_label"] = self.HUMAN_STATUS_LABELS[status]

        items = target_entry.get("items") if isinstance(target_entry.get("items"), list) else []
        items[item_idx] = item
        target_entry["items"] = items
        target_entry["summary"] = self._build_reconciliation_summary(items)
        target_entry["explain"] = {
            "target": target_entry.get("target"),
            "summary": target_entry["summary"],
            "preview": items[:20],
        }
        target_entry["updated_at"] = now
        rows[target_idx] = target_entry
        self.store.save_reconciliations(rows)

        return {
            "status": "ok",
            "operation": "reconciliation_human_review_update",
            "reconciliation_id": target_entry.get("id"),
            "target": target_entry.get("target"),
            "item": item,
            "summary": target_entry.get("summary"),
            "updated_at": now,
        }

    def apply_reconciliation_feedback(
        self,
        *,
        ip: str,
        candidate: str,
        reason: str,
        source: str,
        reconciliation_id: Optional[str] = None,
        actor: Optional[str] = None,
        create_or_update_domain: bool = True,
        set_proxy_default_target_host: bool = True,
        link_ip_domain: bool = True,
        link_domain_proxy_endpoint: bool = True,
        link_ip_proxy_endpoint: bool = True,
    ) -> Dict[str, Any]:
        ipaddress.ip_address(ip)
        normalized_candidate = self._normalize_domain(candidate)
        if not normalized_candidate:
            raise ValueError(f"invalid candidate domain: {candidate}")

        reason_text = str(reason or "").strip()
        if not reason_text:
            raise ValueError("reason is required")
        source_text = str(source or "").strip() or "manual"

        rows, target_idx, target_entry, item_idx, item = self._locate_reconciliation_item(
            ip=ip,
            candidate=normalized_candidate,
            reconciliation_id=reconciliation_id,
        )

        if str(item.get("human_status") or "") != "confirmed":
            raise ValueError("feedback requires human_status=confirmed")

        now = utc_now_iso()
        reconciliation_ref = {
            "reconciliation_id": target_entry.get("id"),
            "target_ip": ip,
            "candidate": normalized_candidate,
            "human_review": item.get("human_review") if isinstance(item.get("human_review"), dict) else {},
        }

        feedback_id = f"feedback-{int(time.time() * 1000)}-{ip.replace(':', '_')}-{normalized_candidate.replace('.', '_')}"
        actions: List[Dict[str, Any]] = []

        domain_asset: Optional[Dict[str, Any]] = None
        if create_or_update_domain:
            domain_asset, domain_action = self._upsert_feedback_domain_asset(
                domain=normalized_candidate,
                now=now,
                actor=actor,
                reason=reason_text,
                source=source_text,
                feedback_id=feedback_id,
                reconciliation_ref=reconciliation_ref,
            )
            actions.append(domain_action)
        else:
            domain_asset = self.store.find_asset(asset_type="domain", value=normalized_candidate)

        relations = self.store.list_asset_relations()
        relation_actions: List[Dict[str, Any]] = []

        ip_asset = self.store.find_asset(asset_type="ip", value=ip)
        proxy_assets = [
            a
            for a in self.store.list_assets()
            if a.get("type") == "proxy_endpoint"
        ]

        if set_proxy_default_target_host:
            updated = 0
            existing = 0
            assets = self.store.list_assets()
            matched_proxy_values = {
                str(ref.get("asset_value") or "")
                for ref in (item.get("matching", {}).get("matched_assets") or [])
                if isinstance(ref, dict) and str(ref.get("asset_type") or "") == "proxy_endpoint"
            }
            for row in assets:
                if row.get("type") != "proxy_endpoint":
                    continue
                key = str(row.get("value") or "")
                if key in matched_proxy_values:
                    if str(row.get("default_target_host") or "").strip().lower() == normalized_candidate:
                        existing += 1
                    else:
                        row["default_target_host"] = normalized_candidate
                        row["updated_at"] = now
                        row["updated_by"] = actor
                        row["feedback_last_id"] = feedback_id
                        row["feedback_last_reason"] = reason_text
                        updated += 1
            if updated > 0:
                self.store.save_assets(assets)
                proxy_assets = [a for a in assets if a.get("type") == "proxy_endpoint"]
            actions.append(
                {
                    "action": "proxy_default_target_host",
                    "status": "updated" if updated > 0 else "unchanged",
                    "updated": updated,
                    "unchanged": existing,
                    "value": normalized_candidate,
                }
            )

        if link_ip_domain and ip_asset and domain_asset:
            relations, r_action = self._upsert_asset_relation(
                relations,
                src_asset=self._asset_ref(ip_asset),
                dst_asset=self._asset_ref(domain_asset),
                relation_type="resolves_to",
                now=now,
                actor=actor,
                reason=reason_text,
                source=source_text,
                feedback_id=feedback_id,
                reconciliation_ref=reconciliation_ref,
            )
            relation_actions.append(r_action)

        if link_domain_proxy_endpoint and domain_asset:
            for proxy in proxy_assets:
                if str(proxy.get("default_target_host") or "").strip().lower() != normalized_candidate:
                    continue
                relations, r_action = self._upsert_asset_relation(
                    relations,
                    src_asset=self._asset_ref(domain_asset),
                    dst_asset=self._asset_ref(proxy),
                    relation_type="proxied_via",
                    now=now,
                    actor=actor,
                    reason=reason_text,
                    source=source_text,
                    feedback_id=feedback_id,
                    reconciliation_ref=reconciliation_ref,
                )
                relation_actions.append(r_action)

        if link_ip_proxy_endpoint and ip_asset:
            for proxy in proxy_assets:
                if str(proxy.get("default_target_host") or "").strip().lower() != normalized_candidate:
                    continue
                relations, r_action = self._upsert_asset_relation(
                    relations,
                    src_asset=self._asset_ref(ip_asset),
                    dst_asset=self._asset_ref(proxy),
                    relation_type="reachable_via_proxy",
                    now=now,
                    actor=actor,
                    reason=reason_text,
                    source=source_text,
                    feedback_id=feedback_id,
                    reconciliation_ref=reconciliation_ref,
                )
                relation_actions.append(r_action)

        if relation_actions:
            self.store.save_asset_relations(relations)
            actions.extend(relation_actions)

        feedback = {
            "id": feedback_id,
            "status": "ok",
            "operation": "reconciliation_feedback_apply",
            "target": {"type": "ip", "value": ip},
            "candidate": normalized_candidate,
            "reconciliation_ref": reconciliation_ref,
            "source": source_text,
            "reason": reason_text,
            "actor": actor,
            "actions": actions,
            "created_at": now,
        }
        self.store.add_reconciliation_feedback(feedback)

        feedback_meta = item.get("feedback") if isinstance(item.get("feedback"), dict) else {}
        fb_history = feedback_meta.get("history") if isinstance(feedback_meta.get("history"), list) else []
        fb_history.append(
            {
                "feedback_id": feedback_id,
                "source": source_text,
                "reason": reason_text,
                "actor": actor,
                "applied_at": now,
                "actions": actions,
            }
        )
        feedback_meta.update(
            {
                "applied": True,
                "last_feedback_id": feedback_id,
                "last_applied_at": now,
                "history": fb_history,
            }
        )
        item["feedback"] = feedback_meta

        items = target_entry.get("items") if isinstance(target_entry.get("items"), list) else []
        items[item_idx] = item
        target_entry["items"] = items
        target_entry["summary"] = self._build_reconciliation_summary(items)
        target_entry["explain"] = {
            "target": target_entry.get("target"),
            "summary": target_entry["summary"],
            "preview": items[:20],
        }
        target_entry["updated_at"] = now
        rows[target_idx] = target_entry
        self.store.save_reconciliations(rows)

        return {
            "status": "ok",
            "operation": "reconciliation_feedback_apply",
            "feedback": feedback,
            "reconciliation_id": target_entry.get("id"),
            "target": target_entry.get("target"),
            "item": item,
            "summary": target_entry.get("summary"),
            "updated_at": now,
        }

    def list_reconciliation_feedbacks(
        self,
        *,
        ip: Optional[str] = None,
        candidate: Optional[str] = None,
        reconciliation_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        rows = self.store.list_reconciliation_feedbacks()
        candidate_normalized = self._normalize_domain(candidate) if candidate else None
        result: List[Dict[str, Any]] = []

        for row in rows:
            if not isinstance(row, dict):
                continue
            target = row.get("target") if isinstance(row.get("target"), dict) else {}
            recon_ref = row.get("reconciliation_ref") if isinstance(row.get("reconciliation_ref"), dict) else {}

            if ip and not (target.get("type") == "ip" and target.get("value") == ip):
                continue
            if candidate_normalized and str(row.get("candidate") or "").strip().lower() != candidate_normalized:
                continue
            if reconciliation_id and str(recon_ref.get("reconciliation_id") or "") != reconciliation_id:
                continue
            result.append(row)

        return result

    def _locate_reconciliation_item(
        self,
        *,
        ip: str,
        candidate: str,
        reconciliation_id: Optional[str],
    ) -> Tuple[List[Dict[str, Any]], int, Dict[str, Any], int, Dict[str, Any]]:
        rows = self.store.list_reconciliations()
        target_idx: Optional[int] = None
        target_entry: Optional[Dict[str, Any]] = None
        if reconciliation_id:
            for idx, row in enumerate(rows):
                if not isinstance(row, dict):
                    continue
                if str(row.get("id") or "") == reconciliation_id:
                    target_idx = idx
                    target_entry = dict(row)
                    break
        else:
            for idx in range(len(rows) - 1, -1, -1):
                row = rows[idx]
                if not isinstance(row, dict):
                    continue
                target = row.get("target") if isinstance(row.get("target"), dict) else {}
                if target.get("type") == "ip" and target.get("value") == ip:
                    target_idx = idx
                    target_entry = dict(row)
                    break

        if target_entry is None or target_idx is None:
            raise ValueError("reconciliation record not found")

        target = target_entry.get("target") if isinstance(target_entry.get("target"), dict) else {}
        if target.get("type") != "ip" or target.get("value") != ip:
            raise ValueError("reconciliation target ip mismatch")

        items = target_entry.get("items") if isinstance(target_entry.get("items"), list) else []
        item_idx: Optional[int] = None
        for idx, item in enumerate(items):
            if not isinstance(item, dict):
                continue
            if str(item.get("candidate") or "").strip().lower() == candidate:
                item_idx = idx
                break

        if item_idx is None:
            raise ValueError(f"candidate not found in reconciliation: {candidate}")

        return rows, target_idx, target_entry, item_idx, dict(items[item_idx])

    def _upsert_feedback_domain_asset(
        self,
        *,
        domain: str,
        now: str,
        actor: Optional[str],
        reason: str,
        source: str,
        feedback_id: str,
        reconciliation_ref: Dict[str, Any],
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        assets = self.store.list_assets()
        existing_idx: Optional[int] = None
        for idx, asset in enumerate(assets):
            if not isinstance(asset, dict):
                continue
            if str(asset.get("type") or "") == "domain" and str(asset.get("value") or "").strip().lower() == domain:
                existing_idx = idx
                break

        action = "created"
        if existing_idx is None:
            domain_asset = {
                "type": "domain",
                "value": domain,
                "port": 443,
                "owner": "reconciliation_feedback",
                "notes": f"feedback confirmed: {reason}",
                "source": "reconciliation_feedback",
                "checked_at": now,
                "created_at": now,
                "updated_at": now,
                "updated_by": actor,
                "feedback_last_id": feedback_id,
                "feedback_last_reason": reason,
                "feedback_last_source": source,
                "reconciliation_ref": reconciliation_ref,
            }
            assets.append(domain_asset)
        else:
            action = "updated"
            current = dict(assets[existing_idx])
            current["updated_at"] = now
            current["updated_by"] = actor
            current["feedback_last_id"] = feedback_id
            current["feedback_last_reason"] = reason
            current["feedback_last_source"] = source
            current["reconciliation_ref"] = reconciliation_ref
            if not current.get("owner"):
                current["owner"] = "reconciliation_feedback"
            assets[existing_idx] = current
            domain_asset = current

        self.store.save_assets(assets)
        return domain_asset, {
            "action": "domain_upsert",
            "status": action,
            "asset_key": f"domain:{domain}",
        }

    def _upsert_asset_relation(
        self,
        relations: List[Dict[str, Any]],
        *,
        src_asset: Dict[str, Any],
        dst_asset: Dict[str, Any],
        relation_type: str,
        now: str,
        actor: Optional[str],
        reason: str,
        source: str,
        feedback_id: str,
        reconciliation_ref: Dict[str, Any],
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        src_key = str(src_asset.get("asset_key") or "")
        dst_key = str(dst_asset.get("asset_key") or "")
        if not src_key or not dst_key:
            return relations, {
                "action": "relation_upsert",
                "status": "skipped",
                "reason": "invalid_asset_key",
                "relation_type": relation_type,
            }

        relation_key = f"{relation_type}:{src_key}->{dst_key}"
        for row in relations:
            if not isinstance(row, dict):
                continue
            if str(row.get("relation_key") or "") != relation_key:
                continue
            row["updated_at"] = now
            row["updated_by"] = actor
            row["last_feedback_id"] = feedback_id
            row["last_reason"] = reason
            row["last_source"] = source
            row["reconciliation_ref"] = reconciliation_ref
            return relations, {
                "action": "relation_upsert",
                "status": "unchanged",
                "relation_key": relation_key,
                "relation_type": relation_type,
            }

        relations.append(
            {
                "relation_key": relation_key,
                "relation_type": relation_type,
                "src_asset": src_asset,
                "dst_asset": dst_asset,
                "created_at": now,
                "updated_at": now,
                "updated_by": actor,
                "last_feedback_id": feedback_id,
                "last_reason": reason,
                "last_source": source,
                "reconciliation_ref": reconciliation_ref,
            }
        )
        return relations, {
            "action": "relation_upsert",
            "status": "created",
            "relation_key": relation_key,
            "relation_type": relation_type,
        }

    def list_reconciliations(self, *, ip: Optional[str] = None, pending_only: bool = False) -> List[Dict[str, Any]]:
        rows = self.store.list_reconciliations()
        filtered: List[Dict[str, Any]] = []
        for x in rows:
            if not isinstance(x, dict):
                continue
            target = x.get("target") if isinstance(x.get("target"), dict) else {}
            if ip and not (target.get("type") == "ip" and target.get("value") == ip):
                continue
            if pending_only:
                pending_count = int((x.get("summary") or {}).get("pending_human_review", 0))
                if pending_count < 1:
                    items = x.get("items") if isinstance(x.get("items"), list) else []
                    pending_count = len(
                        [
                            item
                            for item in items
                            if isinstance(item, dict)
                            and str(item.get("human_status") or "needs_review") == "needs_review"
                        ]
                    )
                if pending_count < 1:
                    continue
            filtered.append(x)
        return filtered

    def list_pending_reconciliation_items(self, *, ip: Optional[str] = None) -> List[Dict[str, Any]]:
        rows = self.list_reconciliations(ip=ip, pending_only=True)
        pending: List[Dict[str, Any]] = []
        for row in rows:
            target = row.get("target") if isinstance(row.get("target"), dict) else {}
            reconciliation_id = row.get("id")
            for item in row.get("items", []) if isinstance(row.get("items"), list) else []:
                if not isinstance(item, dict):
                    continue
                human_status = str(item.get("human_status") or "needs_review")
                if human_status != "needs_review":
                    continue
                pending.append(
                    {
                        "reconciliation_id": reconciliation_id,
                        "target": target,
                        "candidate": item.get("candidate"),
                        "auto_status": item.get("auto_status"),
                        "auto_status_label": item.get("auto_status_label"),
                        "human_status": human_status,
                        "human_status_label": self.HUMAN_STATUS_LABELS[human_status],
                        "confidence": item.get("confidence") if isinstance(item.get("confidence"), dict) else {},
                        "matching": item.get("matching") if isinstance(item.get("matching"), dict) else {},
                    }
                )
        return pending

    def _build_reconciliation_summary(self, items: List[Dict[str, Any]]) -> Dict[str, Any]:
        auto_summary = {"confirmed": 0, "high_suspect": 0, "manual_review": 0}
        human_summary = {"confirmed": 0, "rejected": 0, "ignored": 0, "needs_review": 0}
        feedback_applied = 0

        for item in items:
            if not isinstance(item, dict):
                continue
            auto_status = str(item.get("auto_status") or item.get("status") or "manual_review")
            if auto_status in auto_summary:
                auto_summary[auto_status] += 1

            human_status = str(item.get("human_status") or "needs_review")
            if human_status not in human_summary:
                human_status = "needs_review"
            human_summary[human_status] += 1

            feedback_meta = item.get("feedback") if isinstance(item.get("feedback"), dict) else {}
            if bool(feedback_meta.get("applied")):
                feedback_applied += 1

        total = sum(auto_summary.values())
        return {
            "total": total,
            "confirmed": auto_summary["confirmed"],
            "high_suspect": auto_summary["high_suspect"],
            "manual_review": auto_summary["manual_review"],
            "auto": dict(auto_summary),
            "human": dict(human_summary),
            "pending_human_review": human_summary["needs_review"],
            "feedback": {
                "applied": feedback_applied,
                "pending": max(total - feedback_applied, 0),
            },
        }

    def _latest_discovery_by_ip(self, ip: str) -> Optional[Dict[str, Any]]:
        items = self.list_discoveries(ip=ip)
        if not items:
            return None
        return items[-1]

    def _asset_ref(self, asset: Dict[str, Any]) -> Dict[str, Any]:
        asset_type = str(asset.get("type") or "")
        asset_value = str(asset.get("value") or "")
        return {
            "asset_key": f"{asset_type}:{asset_value}",
            "asset_type": asset_type,
            "asset_value": asset_value,
        }

    def _dedupe_asset_refs(self, refs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        seen = set()
        result = []
        for item in refs:
            if not isinstance(item, dict):
                continue
            key = str(item.get("asset_key") or "")
            if not key or key in seen:
                continue
            seen.add(key)
            result.append(item)
        return result

    def _is_same_root_domain(self, a: str, b: str) -> bool:
        if not a or not b:
            return False
        pa = a.split(".")
        pb = b.split(".")
        if len(pa) < 2 or len(pb) < 2:
            return False
        return pa[-2:] == pb[-2:]

    def _load_discovery_rules(self, rules_path: Optional[Path]) -> Dict[str, Any]:
        default_rules: Dict[str, Any] = {
            "exclude_localhost": True,
            "exclude_private_suffixes": True,
            "private_suffixes": list(self.DEFAULT_PRIVATE_SUFFIXES),
            "exclude_default_page_noise": True,
            "default_page_noise_patterns": list(self.DEFAULT_NOISE_PATTERNS),
            "whitelist": {"domains": [], "suffixes": [], "regex": []},
            "blacklist": {"domains": [], "suffixes": [], "regex": []},
            "prefer": {"root_domains": [], "patterns": [], "bonus": 0.15},
            "weights": {
                "whitelist_bonus": 0.08,
                "preferred_domain_bonus": 0.15,
                "source_kind_adjustments": dict(self.DEFAULT_SOURCE_KIND_ADJUSTMENTS),
            },
            "whitelist_override_blacklist": True,
        }

        stored = self.store.load_discovery_rules()
        merged = self._merge_discovery_rules(default_rules, stored)

        if rules_path is None:
            return merged

        with rules_path.open("r", encoding="utf-8") as f:
            custom = json.load(f)

        if not isinstance(custom, dict):
            raise ValueError("discovery rules must be a JSON object")

        return self._merge_discovery_rules(merged, custom)

    def _merge_discovery_rules(self, base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
        merged = json.loads(json.dumps(base))
        custom = override if isinstance(override, dict) else {}

        for key in (
            "exclude_localhost",
            "exclude_private_suffixes",
            "exclude_default_page_noise",
            "whitelist_override_blacklist",
        ):
            if key in custom:
                merged[key] = bool(custom[key])

        if isinstance(custom.get("private_suffixes"), list):
            merged["private_suffixes"] = [str(x).strip().lower().lstrip(".") for x in custom["private_suffixes"] if str(x).strip()]

        if isinstance(custom.get("default_page_noise_patterns"), list):
            merged["default_page_noise_patterns"] = [str(x).strip().lower() for x in custom["default_page_noise_patterns"] if str(x).strip()]

        for key in ("whitelist", "blacklist"):
            block = custom.get(key)
            if isinstance(block, dict):
                merged_block = merged[key]
                for field in ("domains", "suffixes", "regex"):
                    if isinstance(block.get(field), list):
                        merged_block[field] = [str(x).strip().lower() for x in block[field] if str(x).strip()]
                merged[key] = merged_block

        prefer = custom.get("prefer")
        if isinstance(prefer, dict):
            merged_prefer = merged["prefer"]
            if isinstance(prefer.get("root_domains"), list):
                merged_prefer["root_domains"] = [str(x).strip().lower() for x in prefer["root_domains"] if str(x).strip()]
            if isinstance(prefer.get("patterns"), list):
                merged_prefer["patterns"] = [str(x).strip() for x in prefer["patterns"] if str(x).strip()]
            if "bonus" in prefer:
                try:
                    merged_prefer["bonus"] = float(prefer.get("bonus"))
                except (TypeError, ValueError):
                    pass
            merged["prefer"] = merged_prefer

        weights = custom.get("weights")
        if isinstance(weights, dict):
            merged_weights = merged["weights"]
            for field in ("whitelist_bonus", "preferred_domain_bonus"):
                if field in weights:
                    try:
                        merged_weights[field] = float(weights.get(field))
                    except (TypeError, ValueError):
                        pass
            if isinstance(weights.get("source_kind_adjustments"), dict):
                merged_adjustments = merged_weights["source_kind_adjustments"]
                for k, v in weights["source_kind_adjustments"].items():
                    try:
                        merged_adjustments[str(k)] = float(v)
                    except (TypeError, ValueError):
                        continue
                merged_weights["source_kind_adjustments"] = merged_adjustments
            merged["weights"] = merged_weights

        return merged

    def save_discovery_rules(self, rules_path: Path) -> Dict[str, Any]:
        with rules_path.open("r", encoding="utf-8") as f:
            payload = json.load(f)
        if not isinstance(payload, dict):
            raise ValueError("discovery rules must be a JSON object")
        merged = self._merge_discovery_rules(self._load_discovery_rules(None), payload)
        self.store.append_discovery_rule_version(
            merged,
            action="set",
            meta={"source": "cli_rules_set", "rules_path": str(rules_path.resolve())},
        )
        return merged

    def get_discovery_rules(self) -> Dict[str, Any]:
        return self._load_discovery_rules(None)

    def get_discovery_rule_history(self, *, limit: Optional[int] = None) -> List[Dict[str, Any]]:
        items = self.store.list_discovery_rule_versions()
        if limit is not None and limit > 0:
            items = items[-limit:]
        return list(reversed(items))

    def rollback_discovery_rules(self, version: int) -> Dict[str, Any]:
        target = self.store.get_discovery_rule_version(version)
        if target is None:
            raise ValueError(f"discovery rule version not found: {version}")

        rules = target.get("rules")
        if not isinstance(rules, dict):
            raise ValueError(f"invalid rules payload for version: {version}")

        rollback_entry = self.store.append_discovery_rule_version(
            rules,
            action="rollback",
            meta={
                "source": "cli_rules_rollback",
                "rollback_to_version": version,
                "rollback_to_version_id": target.get("version_id"),
            },
        )

        return {
            "rolled_back_to": {
                "version": target.get("version"),
                "version_id": target.get("version_id"),
                "created_at": target.get("created_at"),
            },
            "new_active_version": {
                "version": rollback_entry.get("version"),
                "version_id": rollback_entry.get("version_id"),
                "created_at": rollback_entry.get("created_at"),
                "action": rollback_entry.get("action"),
            },
            "rules": rules,
        }

    def _latest_rule_version_meta(self) -> Optional[Dict[str, Any]]:
        versions = self.store.list_discovery_rule_versions()
        if not versions:
            return None
        last = versions[-1]
        return {
            "version": last.get("version"),
            "version_id": last.get("version_id"),
            "action": last.get("action"),
            "created_at": last.get("created_at"),
        }

    def _compress_discovery_explain(
        self,
        discovery: Dict[str, Any],
        *,
        only_kept: bool,
        max_candidates: int,
    ) -> Dict[str, Any]:
        candidates = discovery.get("candidates") if isinstance(discovery.get("candidates"), list) else []
        if only_kept:
            candidates = [c for c in candidates if isinstance(c, dict) and c.get("status") == "kept"]

        if max_candidates < 1:
            max_candidates = 1

        contexts = discovery.get("contexts") if isinstance(discovery.get("contexts"), dict) else {}
        filtering_ctx = contexts.get("filtering") if isinstance(contexts.get("filtering"), dict) else {}

        def _candidate_row(item: Dict[str, Any]) -> Dict[str, Any]:
            confidence = item.get("confidence") if isinstance(item.get("confidence"), dict) else {}
            sources = item.get("sources") if isinstance(item.get("sources"), list) else []
            filtering = item.get("filtering") if isinstance(item.get("filtering"), dict) else {}
            source_kinds: List[str] = []
            for s in sources:
                if not isinstance(s, dict):
                    continue
                kind = str(s.get("kind") or "").strip()
                if kind and kind not in source_kinds:
                    source_kinds.append(kind)

            return {
                "candidate": item.get("candidate"),
                "status": item.get("status"),
                "score": confidence.get("score"),
                "level": confidence.get("level"),
                "source_kinds": source_kinds,
                "signal_count": confidence.get("signal_count", len(source_kinds)),
                "filter_reasons": filtering.get("reasons") or [],
            }

        compact = [_candidate_row(c) for c in candidates if isinstance(c, dict)]
        compact = sorted(compact, key=lambda x: float(x.get("score") or 0), reverse=True)

        return {
            "target": discovery.get("target"),
            "label": discovery.get("label"),
            "generated_at": discovery.get("generated_at"),
            "candidate_total": len(candidates),
            "candidate_shown": min(len(compact), max_candidates),
            "candidate_omitted": max(len(compact) - max_candidates, 0),
            "summary": discovery.get("summary") if isinstance(discovery.get("summary"), dict) else {},
            "contexts": {
                "ptr_records": ((contexts.get("ptr") or {}).get("record_count") if isinstance(contexts.get("ptr"), dict) else 0),
                "http_records": ((contexts.get("http") or {}).get("record_count") if isinstance(contexts.get("http"), dict) else 0),
                "dns_records": ((contexts.get("dns") or {}).get("record_count") if isinstance(contexts.get("dns"), dict) else 0),
                "tls_records": ((contexts.get("tls_sni") or {}).get("record_count") if isinstance(contexts.get("tls_sni"), dict) else 0),
                "passive_enrichment_records": ((contexts.get("passive_enrichment") or {}).get("record_count") if isinstance(contexts.get("passive_enrichment"), dict) else 0),
                "asn_available": bool((contexts.get("asn") or {}).get("available")) if isinstance(contexts.get("asn"), dict) else False,
                "active_rule_version": filtering_ctx.get("active_rule_version"),
            },
            "candidates": compact[:max_candidates],
        }

    def _apply_filter_and_scoring(self, candidates: List[Dict[str, Any]], rules: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        result: List[Dict[str, Any]] = []
        filter_reason_stats: Dict[str, int] = {}

        for item in candidates:
            candidate = dict(item)
            domain = str(candidate.get("candidate") or "")
            confidence = dict(candidate.get("confidence") or {})
            base_score = float(confidence.get("score", 0.05))
            score = base_score

            filter_reasons: List[str] = []
            rule_hits: List[Dict[str, Any]] = []
            adjustments: List[Dict[str, Any]] = []
            post_status = "kept"

            def add_filter(rule: str, reason: str) -> None:
                nonlocal post_status
                post_status = "filtered"
                filter_reasons.append(reason)
                rule_hits.append({"rule": rule, "action": "filter", "reason": reason})
                filter_reason_stats[reason] = filter_reason_stats.get(reason, 0) + 1

            def add_adjust(rule: str, delta: float, reason: str) -> None:
                nonlocal score
                score += delta
                adjustments.append({"rule": rule, "delta": round(delta, 3), "reason": reason})
                rule_hits.append({"rule": rule, "action": "adjust", "delta": round(delta, 3), "reason": reason})

            if rules.get("exclude_localhost", True) and (domain == "localhost" or domain.endswith(".localhost")):
                add_filter("exclude_localhost", "命中 localhost 规则")

            if rules.get("exclude_private_suffixes", True):
                for suffix in rules.get("private_suffixes", []):
                    sfx = str(suffix).strip().lower().lstrip(".")
                    if not sfx:
                        continue
                    if domain == sfx or domain.endswith(f".{sfx}"):
                        add_filter("exclude_private_suffixes", f"命中内网/保留后缀: .{sfx}")
                        break

            if rules.get("exclude_default_page_noise", True) and self._looks_like_http_noise_candidate(candidate, rules):
                add_filter("exclude_default_page_noise", "命中默认页品牌词噪声")

            black_hits = self._match_rule_block(domain, rules.get("blacklist"))
            white_hits = self._match_rule_block(domain, rules.get("whitelist"))

            if black_hits:
                if not (rules.get("whitelist_override_blacklist", True) and white_hits):
                    add_filter("blacklist", f"命中黑名单规则: {', '.join(black_hits)}")
                else:
                    rule_hits.append(
                        {
                            "rule": "whitelist_override_blacklist",
                            "action": "override",
                            "reason": "白名单覆盖黑名单",
                        }
                    )

            if white_hits:
                bonus = float(rules.get("weights", {}).get("whitelist_bonus", 0.08))
                add_adjust("whitelist_bonus", bonus, f"命中白名单规则: {', '.join(white_hits)}")

            prefer_hits = self._match_prefer_block(domain, rules.get("prefer"))
            if prefer_hits:
                bonus = float(
                    rules.get("prefer", {}).get(
                        "bonus",
                        rules.get("weights", {}).get("preferred_domain_bonus", 0.15),
                    )
                )
                add_adjust("preferred_domain_bonus", bonus, f"命中偏好模式: {', '.join(prefer_hits)}")

            source_adjustments = rules.get("weights", {}).get("source_kind_adjustments", {})
            if isinstance(source_adjustments, dict):
                source_kinds = {
                    str(s.get("source_kind"))
                    for s in confidence.get("signals", [])
                    if isinstance(s, dict) and s.get("source_kind")
                }
                delta_sum = 0.0
                matched_kinds: List[str] = []
                for sk in sorted(source_kinds):
                    if sk in source_adjustments:
                        try:
                            delta_sum += float(source_adjustments.get(sk))
                            matched_kinds.append(sk)
                        except (TypeError, ValueError):
                            continue
                if delta_sum:
                    delta_sum = max(min(delta_sum, 0.25), -0.25)
                    add_adjust("source_kind_adjustments", delta_sum, f"按来源类型修正: {', '.join(matched_kinds)}")

            score = max(min(score, 0.99), 0.01)
            level = "high" if score >= 0.75 else "medium" if score >= 0.45 else "low"

            candidate["status_before_filter"] = "candidate"
            candidate["status"] = post_status
            candidate["status_after_filter"] = post_status
            candidate["filtering"] = {
                "pre_status": "candidate",
                "post_status": post_status,
                "reasons": filter_reasons,
                "rule_hits": rule_hits,
            }
            candidate["score_adjustments"] = adjustments
            candidate["confidence"] = {
                **confidence,
                "base_score": round(base_score, 3),
                "score": round(score, 3),
                "level": level if post_status == "kept" else "filtered",
            }
            candidate["updated_at"] = utc_now_iso()
            result.append(candidate)

        return result, {
            "total": len(candidates),
            "kept": len([x for x in result if x.get("status") == "kept"]),
            "filtered": len([x for x in result if x.get("status") == "filtered"]),
            "reason_stats": filter_reason_stats,
        }

    def _match_rule_block(self, domain: str, block: Any) -> List[str]:
        if not isinstance(block, dict):
            return []
        hits: List[str] = []

        for d in block.get("domains", []):
            val = str(d).strip().lower()
            if val and domain == val:
                hits.append(f"domain:{val}")

        for s in block.get("suffixes", []):
            val = str(s).strip().lower().lstrip(".")
            if val and (domain == val or domain.endswith(f".{val}")):
                hits.append(f"suffix:{val}")

        for pattern in block.get("regex", []):
            p = str(pattern).strip()
            if not p:
                continue
            try:
                if re.search(p, domain):
                    hits.append(f"regex:{p}")
            except re.error:
                continue

        return hits

    def _match_prefer_block(self, domain: str, prefer: Any) -> List[str]:
        if not isinstance(prefer, dict):
            return []
        hits: List[str] = []

        for root_domain in prefer.get("root_domains", []):
            rd = str(root_domain).strip().lower().lstrip(".")
            if rd and (domain == rd or domain.endswith(f".{rd}")):
                hits.append(f"root_domain:{rd}")

        for pattern in prefer.get("patterns", []):
            p = str(pattern).strip()
            if not p:
                continue
            try:
                if re.search(p, domain):
                    hits.append(f"pattern:{p}")
            except re.error:
                continue

        return hits

    def _looks_like_http_noise_candidate(self, candidate: Dict[str, Any], rules: Dict[str, Any]) -> bool:
        sources = candidate.get("sources") or []
        if not sources or not all(str(s.get("kind", "")).startswith("http_") for s in sources if isinstance(s, dict)):
            return False

        domain = str(candidate.get("candidate") or "")
        patterns = [str(p).strip().lower() for p in rules.get("default_page_noise_patterns", []) if str(p).strip()]
        if not patterns:
            return False

        return any(p in domain for p in patterns)

    def _build_asn_context(
        self,
        ip: str,
        ip_assets: List[Dict[str, Any]],
        *,
        source_name: Optional[str],
        provider: Optional[str],
    ) -> Dict[str, Any]:
        asn_data = None
        for asset in ip_assets:
            if isinstance(asset.get("asn"), dict):
                asn_data = dict(asset.get("asn"))
                break

        source = "asset_cached"
        if asn_data is None:
            try:
                lookup = self.asn_service.query_ip(ip, source_name=source_name, provider=provider)
                asn_data = lookup.get("asn") if isinstance(lookup, dict) else None
                source = "asn_lookup"
            except Exception as exc:  # noqa: BLE001
                return {
                    "available": False,
                    "source": "none",
                    "reason": str(exc),
                }

        if not isinstance(asn_data, dict):
            return {"available": False, "source": source, "reason": "asn_not_found"}

        return {
            "available": True,
            "source": source,
            "asn_number": asn_data.get("asn_number"),
            "asn_organization": asn_data.get("asn_organization"),
            "asn_network": asn_data.get("asn_network"),
            "raw": asn_data,
        }

    def _build_ip_segment_context(self, ip: str, asn_context: Dict[str, Any]) -> Dict[str, Any]:
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.version == 4:
            fallback_network = str(ipaddress.ip_network(f"{ip}/24", strict=False))
        else:
            fallback_network = str(ipaddress.ip_network(f"{ip}/64", strict=False))

        network = asn_context.get("asn_network") if isinstance(asn_context, dict) else None
        if not isinstance(network, str) or not network:
            network = fallback_network

        return {
            "ip": ip,
            "family": f"ipv{ip_obj.version}",
            "network": network,
            "heuristic": "asn_network_or_prefix_fallback",
        }

    def _build_dns_context(self, ip: str, dns_probes: List[Dict[str, Any]]) -> Dict[str, Any]:
        records: List[Dict[str, Any]] = []
        for item in dns_probes:
            target = item.get("target") if isinstance(item.get("target"), dict) else {}
            domain = target.get("value")
            if not isinstance(domain, str):
                continue
            probe_records = item.get("records") if isinstance(item.get("records"), list) else []
            matched_ips: List[str] = []
            norm_records: List[Dict[str, Any]] = []
            for row in probe_records:
                if not isinstance(row, dict):
                    continue
                probe_ip = row.get("ip")
                if not isinstance(probe_ip, str):
                    continue
                family = row.get("family") if isinstance(row.get("family"), str) else None
                norm_records.append({"family": family, "ip": probe_ip})
                if probe_ip == ip and probe_ip not in matched_ips:
                    matched_ips.append(probe_ip)

            if not matched_ips:
                continue

            records.append(
                {
                    "checked_at": item.get("checked_at"),
                    "domain": domain,
                    "matched_ips": matched_ips,
                    "records": norm_records,
                    "resolved_count": int(item.get("resolved_count") or len(norm_records)),
                }
            )

        return {
            "available": bool(records),
            "record_count": len(records),
            "records": records,
        }

    def _build_tls_sni_context(self, ip_assets: List[Dict[str, Any]]) -> Dict[str, Any]:
        records: List[Dict[str, Any]] = []
        for asset in ip_assets:
            tls = asset.get("tls") if isinstance(asset.get("tls"), dict) else {}
            san_dns = tls.get("san_dns") if isinstance(tls.get("san_dns"), list) else []
            record = {
                "checked_at": asset.get("checked_at"),
                "sni": asset.get("sni"),
                "subject_cn": tls.get("subject_cn"),
                "san_dns": [x for x in san_dns if isinstance(x, str)],
                "not_after": tls.get("not_after"),
                "days_until_expiry": tls.get("days_until_expiry"),
            }
            records.append(record)
        return {
            "available": bool(records),
            "record_count": len(records),
            "records": records,
        }

    def _build_ptr_context(self, ptr_probes: List[Dict[str, Any]]) -> Dict[str, Any]:
        records: List[Dict[str, Any]] = []
        for item in ptr_probes:
            aliases = item.get("aliases") if isinstance(item.get("aliases"), list) else []
            records.append(
                {
                    "checked_at": item.get("checked_at"),
                    "hostname": item.get("hostname"),
                    "aliases": [a for a in aliases if isinstance(a, str)],
                }
            )
        return {
            "available": bool(records),
            "record_count": len(records),
            "records": records,
        }

    def _build_http_context(self, http_probes: List[Dict[str, Any]]) -> Dict[str, Any]:
        records: List[Dict[str, Any]] = []
        for item in http_probes:
            title = item.get("title") if isinstance(item.get("title"), str) else ""
            server_header = item.get("server_header") if isinstance(item.get("server_header"), str) else ""
            fingerprint_raw = f"{title.strip().lower()}|{server_header.strip().lower()}"
            fingerprint = fingerprint_raw[:160] if fingerprint_raw else None
            records.append(
                {
                    "checked_at": item.get("checked_at"),
                    "scheme": item.get("scheme"),
                    "port": item.get("port"),
                    "http_status": item.get("http_status"),
                    "title": title,
                    "server_header": server_header,
                    "default_page_fingerprint": fingerprint,
                    "response_headers": item.get("response_headers") if isinstance(item.get("response_headers"), dict) else {},
                }
            )
        return {
            "available": bool(records),
            "record_count": len(records),
            "records": records,
        }

    def _build_passive_enrichment_context(self, ip: str, *, seed_domains: List[str]) -> Dict[str, Any]:
        service = PassiveEnrichmentService(self.store)
        source_list = service.list_sources()
        source_names = [str(s.get("name")) for s in source_list if isinstance(s, dict) and s.get("name")]

        all_records: List[Dict[str, Any]] = []
        errors: List[str] = []

        for source in source_list:
            name = source.get("name")
            try:
                result = service.enrich_ip(
                    ip,
                    source_name=str(name) if name else None,
                    seed_domains=seed_domains,
                )
                records = result.get("records") if isinstance(result, dict) else []
                if isinstance(records, list):
                    for item in records:
                        if not isinstance(item, dict):
                            continue
                        all_records.append(
                            {
                                "domain": item.get("domain"),
                                "source": item.get("source"),
                                "source_kind": item.get("source_kind"),
                                "reason": item.get("reason"),
                                "confidence": item.get("confidence"),
                                "evidence": item.get("evidence") if isinstance(item.get("evidence"), dict) else {},
                                "passive_only": True,
                            }
                        )
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{name}: {exc}")

        dedup: Dict[tuple, Dict[str, Any]] = {}
        for item in all_records:
            key = (item.get("domain"), item.get("source"), item.get("source_kind"), item.get("reason"))
            existing = dedup.get(key)
            if existing is None or float(item.get("confidence") or 0) > float(existing.get("confidence") or 0):
                dedup[key] = item

        records = list(dedup.values())

        return {
            "available": bool(records),
            "record_count": len(records),
            "source_count": len(source_list),
            "source_names": source_names,
            "seed_domains": list(seed_domains),
            "seed_domain_count": len(seed_domains),
            "records": records,
            "policy": {
                "mode": "passive_only",
                "unauthorized_third_party_scan": False,
                "active_scan": False,
            },
            "errors": errors,
        }

    def _derive_passive_seed_domains(
        self,
        ip_assets: List[Dict[str, Any]],
        ptr_context: Dict[str, Any],
        *,
        manual_seed_domains: List[str],
    ) -> List[str]:
        seeds: List[str] = []

        for value in manual_seed_domains:
            normalized = self._normalize_domain(str(value))
            if normalized and normalized not in seeds:
                seeds.append(normalized)

        for asset in ip_assets:
            sni = asset.get("sni")
            if isinstance(sni, str):
                normalized = self._normalize_domain(sni)
                if normalized and normalized not in seeds:
                    seeds.append(normalized)

            tls = asset.get("tls") if isinstance(asset.get("tls"), dict) else {}
            subject_cn = tls.get("subject_cn")
            if isinstance(subject_cn, str):
                normalized = self._normalize_domain(subject_cn)
                if normalized and normalized not in seeds:
                    seeds.append(normalized)

            san_dns = tls.get("san_dns") if isinstance(tls.get("san_dns"), list) else []
            for san in san_dns:
                if not isinstance(san, str):
                    continue
                normalized = self._normalize_domain(san)
                if normalized and normalized not in seeds:
                    seeds.append(normalized)

        ptr_records = ptr_context.get("records") if isinstance(ptr_context, dict) else []
        if isinstance(ptr_records, list):
            for item in ptr_records:
                if not isinstance(item, dict):
                    continue
                hostname = item.get("hostname")
                if isinstance(hostname, str):
                    normalized = self._normalize_domain(hostname)
                    if normalized and normalized not in seeds:
                        seeds.append(normalized)
                aliases = item.get("aliases") if isinstance(item.get("aliases"), list) else []
                for alias in aliases:
                    if not isinstance(alias, str):
                        continue
                    normalized = self._normalize_domain(alias)
                    if normalized and normalized not in seeds:
                        seeds.append(normalized)

        return seeds[:20]

    def _add_candidate(
        self,
        candidate_index: Dict[str, Dict[str, Any]],
        *,
        domain: str,
        ip: str,
        source_kind: str,
        source_data: Dict[str, Any],
        reason: str,
        base_confidence: float,
    ) -> None:
        normalized = self._normalize_domain(domain)
        if not normalized:
            return

        item = candidate_index.get(normalized)
        if item is None:
            item = {
                "candidate": normalized,
                "candidate_type": "domain",
                "associated_ips": [ip],
                "reasons": [],
                "sources": [],
                "confidence_signals": [],
                "confidence": {
                    "score": 0.0,
                    "level": "low",
                    "method": "weighted_clue_aggregation",
                },
            }
            candidate_index[normalized] = item

        if ip not in item["associated_ips"]:
            item["associated_ips"].append(ip)

        if reason not in item["reasons"]:
            item["reasons"].append(reason)

        item["sources"].append(
            {
                "kind": source_kind,
                "data": source_data,
                "reason": reason,
            }
        )

        item["confidence_signals"].append({"source_kind": source_kind, "weight": base_confidence})

    def _finalize_candidate(self, candidate: Dict[str, Any]) -> Dict[str, Any]:
        signals = candidate.get("confidence_signals") or []
        if signals:
            score = max(min(sum(float(s.get("weight", 0.0)) for s in signals) / len(signals), 0.99), 0.05)
        else:
            score = 0.05

        level = "high" if score >= 0.75 else "medium" if score >= 0.45 else "low"
        candidate["confidence"] = {
            "base_score": round(score, 3),
            "score": round(score, 3),
            "level": level,
            "method": "weighted_clue_aggregation",
            "signal_count": len(signals),
            "signals": signals,
        }
        candidate["associated_ips"] = sorted(set(candidate.get("associated_ips", [])))
        candidate["updated_at"] = utc_now_iso()
        return candidate

    def _extract_domains_from_text(self, text: str) -> List[str]:
        if not text:
            return []
        matches = re.findall(
            r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b",
            text,
        )
        return sorted({m.lower() for m in matches})

    def _normalize_domain(self, domain: str) -> Optional[str]:
        d = domain.strip().strip(".").lower()
        if not d or len(d) > 253:
            return None
        if self._looks_like_ip(d):
            return None
        if not re.match(r"^[a-z0-9.-]+$", d):
            return None
        if "." not in d:
            return None
        labels = d.split(".")
        for label in labels:
            if not label or len(label) > 63:
                return None
            if label.startswith("-") or label.endswith("-"):
                return None
        return d

    def _looks_like_ip(self, value: str) -> bool:
        try:
            ipaddress.ip_address(value)
            return True
        except ValueError:
            return False


class AnalysisService:
    """统一分析入口：支持 ip 必填 + domain 可选，输出稳定前后端契约。"""

    SCHEMA_VERSION = "analyze.v1"
    STATUS_SUCCESS = "success"
    STATUS_PARTIAL = "partial"
    STATUS_FAILED = "failed"

    def __init__(
        self,
        store: AssetStore,
        probe_service: ProbeService,
        tls_service: TlsService,
        discovery_service: DomainDiscoveryService,
    ) -> None:
        self.store = store
        self.probes = probe_service
        self.tls = tls_service
        self.discovery = discovery_service

    def inspect_target(
        self,
        *,
        ip: str,
        domain: Optional[str] = None,
        label: Optional[str] = None,
        source_name: Optional[str] = None,
        provider: Optional[str] = None,
        rules_path: Optional[Path] = None,
        explain_limit: int = 12,
        seed_domains: Optional[List[str]] = None,
        run_reconcile: bool = True,
        save: bool = True,
        timeout_dns: float = 6.0,
        timeout_http: float = 8.0,
        timeout_tls: float = 8.0,
        port_tls: int = 443,
        http_path: str = "/",
    ) -> Dict[str, Any]:
        started = time.time()
        analysis_id = f"analysis-{int(started * 1000)}-{str(ip).replace(':', '_')}"
        errors: List[Dict[str, Any]] = []

        normalized_ip, ip_error = self._normalize_ip(ip)
        if ip_error:
            errors.append(ip_error)

        normalized_domain: Optional[str] = None
        if isinstance(domain, str) and domain.strip():
            normalized_domain = self._normalize_domain(domain)
            if not normalized_domain:
                errors.append(
                    self._error(
                        stage="input",
                        code="invalid_domain",
                        message=f"invalid domain: {domain}",
                        details={"domain": domain},
                    )
                )

        input_payload: Dict[str, Any] = {
            "ip": normalized_ip,
            "domain": normalized_domain,
            "label": label,
            "source_name": source_name,
            "provider": provider,
            "rules_path": str(rules_path.resolve()) if isinstance(rules_path, Path) else None,
            "seed_domains": [str(x).strip() for x in (seed_domains or []) if str(x).strip()],
            "controls": {
                "run_reconcile": bool(run_reconcile),
                "save": bool(save),
                "explain_limit": int(explain_limit),
                "timeouts": {
                    "dns_seconds": float(timeout_dns),
                    "http_seconds": float(timeout_http),
                    "tls_seconds": float(timeout_tls),
                },
                "tls_port": int(port_tls),
                "http_path": str(http_path),
            },
        }

        domain_probe_context: Dict[str, Any] = {
            "enabled": bool(normalized_domain),
            "status": "skipped" if not normalized_domain else self.STATUS_SUCCESS,
            "target_domain": normalized_domain,
            "checks": {
                "dns": None,
                "http": None,
                "https": None,
                "tls_domain": None,
                "tls_ip_sni": None,
            },
            "signals": {
                "dns_hit_target_ip": False,
                "tls_domain_name_covered": False,
                "tls_sni_cert_hit": False,
                "http_https_reachable": False,
            },
            "external_candidates": [],
            "error_count": 0,
        }
        ip_tls_context: Dict[str, Any] = {
            "enabled": bool(normalized_ip),
            "status": "skipped" if not normalized_ip else self.STATUS_SUCCESS,
            "check": None,
            "signals": {
                "subject_cn_candidate_count": 0,
                "san_dns_candidate_count": 0,
                "wildcard_candidate_count": 0,
            },
            "external_candidates": [],
            "error_count": 0,
        }

        discovery_block: Dict[str, Any] = {
            "status": "skipped",
            "target": {"type": "ip", "value": normalized_ip},
            "summary": {},
            "explain": {},
            "generated_at": None,
        }
        reconciliation_block: Dict[str, Any] = {
            "enabled": bool(run_reconcile),
            "status": "skipped",
            "summary": {},
            "result": None,
        }

        external_candidates: List[Dict[str, Any]] = []
        if normalized_ip:
            ip_tls_context, ip_tls_candidates, ip_tls_errors = self._run_ip_tls_probe(
                ip=normalized_ip,
                timeout_tls=timeout_tls,
                port_tls=port_tls,
            )
            external_candidates.extend(ip_tls_candidates)
            errors.extend(ip_tls_errors)

        if normalized_ip and normalized_domain:
            domain_probe_context, domain_probe_candidates, probe_errors = self._run_domain_probe(
                ip=normalized_ip,
                domain=normalized_domain,
                timeout_dns=timeout_dns,
                timeout_http=timeout_http,
                timeout_tls=timeout_tls,
                port_tls=port_tls,
                http_path=http_path,
                save=save,
            )
            external_candidates.extend(domain_probe_candidates)
            errors.extend(probe_errors)

        can_run_discovery = normalized_ip is not None and not any(
            e.get("code") in {"invalid_ip", "invalid_domain"} for e in errors
        )

        discovery_result: Optional[Dict[str, Any]] = None
        if can_run_discovery and normalized_ip:
            try:
                discovery_result = self.discovery.generate_for_ip(
                    normalized_ip,
                    source_name=source_name,
                    provider=provider,
                    label=label or "analyze-entry",
                    rules_path=rules_path,
                    explain_limit=explain_limit,
                    seed_domains=seed_domains,
                    external_candidates=external_candidates,
                    analyze_context={
                        "analysis_id": analysis_id,
                        "schema_version": self.SCHEMA_VERSION,
                        "input": {"ip": normalized_ip, "domain": normalized_domain},
                        "domain_probe": domain_probe_context,
                        "ip_tls_probe": ip_tls_context,
                        "external_candidate_count": len(external_candidates),
                    },
                )
                discovery_status = self.STATUS_SUCCESS if discovery_result.get("status") == "ok" else self.STATUS_FAILED
                discovery_block = {
                    "status": discovery_status,
                    "target": discovery_result.get("target"),
                    "summary": discovery_result.get("summary") or {},
                    "explain": discovery_result.get("explain") or {},
                    "generated_at": discovery_result.get("generated_at"),
                }
                if discovery_status == self.STATUS_FAILED:
                    errors.append(
                        self._error(
                            stage="discovery",
                            code="discovery_not_ok",
                            message="discovery returned non-ok status",
                            details={"status": discovery_result.get("status")},
                        )
                    )
            except Exception as exc:  # noqa: BLE001
                discovery_block = {
                    "status": self.STATUS_FAILED,
                    "target": {"type": "ip", "value": normalized_ip},
                    "summary": {},
                    "explain": {},
                    "generated_at": utc_now_iso(),
                }
                errors.append(
                    self._error(
                        stage="discovery",
                        code="discovery_exception",
                        message=str(exc),
                    )
                )

        if run_reconcile and normalized_ip and discovery_block.get("status") == self.STATUS_SUCCESS:
            try:
                reconciliation_result = self.discovery.reconcile_candidates_for_ip(
                    normalized_ip,
                    label=label or "analyze-entry",
                    refresh_discovery=False,
                    seed_domains=seed_domains,
                )
                reconcile_status = self.STATUS_SUCCESS if reconciliation_result.get("status") == "ok" else self.STATUS_FAILED
                reconciliation_block = {
                    "enabled": True,
                    "status": reconcile_status,
                    "summary": reconciliation_result.get("summary") or {},
                    "result": reconciliation_result,
                }
                if reconcile_status == self.STATUS_FAILED:
                    errors.append(
                        self._error(
                            stage="reconciliation",
                            code="reconcile_not_ok",
                            message="reconciliation returned non-ok status",
                            details={"status": reconciliation_result.get("status")},
                        )
                    )
            except Exception as exc:  # noqa: BLE001
                reconciliation_block = {
                    "enabled": True,
                    "status": self.STATUS_FAILED,
                    "summary": {},
                    "result": None,
                }
                errors.append(
                    self._error(
                        stage="reconciliation",
                        code="reconcile_exception",
                        message=str(exc),
                    )
                )

        overall_status = self._derive_overall_status(
            has_validation_error=any(e.get("stage") == "input" for e in errors),
            discovery_status=discovery_block.get("status"),
            reconciliation_status=reconciliation_block.get("status"),
            has_errors=bool(errors),
        )

        signals = {
            "external_candidates_count": len(external_candidates),
            "external_candidate_domains": sorted(
                {
                    str(x.get("domain")).strip().lower()
                    for x in external_candidates
                    if isinstance(x, dict) and isinstance(x.get("domain"), str)
                }
            ),
            "external_candidates_by_kind": self._external_candidate_kind_counts(external_candidates),
        }

        result = {
            "status": overall_status,
            "operation": "analyze_target",
            "analysis_id": analysis_id,
            "input": input_payload,
            "domain_probe": domain_probe_context,
            "ip_tls_probe": ip_tls_context,
            "signals": signals,
            "discovery": discovery_block,
            "reconciliation": reconciliation_block,
            "errors": errors,
            "meta": {
                "schema_version": self.SCHEMA_VERSION,
                "generated_at": utc_now_iso(),
                "duration_ms": int((time.time() - started) * 1000),
                "saved": False,
            },
        }

        if save and normalized_ip:
            result["meta"]["saved"] = True
            self.store.add_analysis(result)

        return result

    def list_analyses(self, *, ip: Optional[str] = None, domain: Optional[str] = None) -> List[Dict[str, Any]]:
        rows = self.store.list_analyses()
        ip_norm = str(ip).strip() if isinstance(ip, str) and ip.strip() else None
        domain_norm = self._normalize_domain(domain) if isinstance(domain, str) and domain.strip() else None

        filtered: List[Dict[str, Any]] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            inp = row.get("input") if isinstance(row.get("input"), dict) else {}
            row_ip = inp.get("ip")
            row_domain = inp.get("domain")
            if ip_norm and row_ip != ip_norm:
                continue
            if domain_norm and row_domain != domain_norm:
                continue
            filtered.append(row)
        return filtered

    def contract_schema(self) -> Dict[str, Any]:
        return {
            "name": "analyze_target_contract",
            "version": self.SCHEMA_VERSION,
            "status_enum": [self.STATUS_SUCCESS, self.STATUS_PARTIAL, self.STATUS_FAILED],
            "input": {
                "required": ["ip"],
                "optional": ["domain", "label", "source_name", "provider", "rules_path", "seed_domains", "controls"],
                "controls": {
                    "run_reconcile": "bool",
                    "save": "bool",
                    "explain_limit": "int",
                    "timeouts": {
                        "dns_seconds": "float",
                        "http_seconds": "float",
                        "tls_seconds": "float",
                    },
                    "tls_port": "int",
                    "http_path": "str",
                },
            },
            "output": {
                "required": ["status", "operation", "analysis_id", "input", "domain_probe", "ip_tls_probe", "signals", "discovery", "reconciliation", "errors", "meta"],
                "domain_probe": {
                    "required": ["enabled", "status", "target_domain", "checks", "signals", "external_candidates", "error_count"],
                    "status_enum": [self.STATUS_SUCCESS, self.STATUS_PARTIAL, self.STATUS_FAILED, "skipped"],
                },
                "ip_tls_probe": {
                    "required": ["enabled", "status", "check", "signals", "external_candidates", "error_count"],
                    "status_enum": [self.STATUS_SUCCESS, self.STATUS_PARTIAL, self.STATUS_FAILED, "skipped"],
                },
                "discovery": {
                    "required": ["status", "target", "summary", "explain", "generated_at"],
                    "status_enum": [self.STATUS_SUCCESS, self.STATUS_FAILED, "skipped"],
                },
                "reconciliation": {
                    "required": ["enabled", "status", "summary", "result"],
                    "status_enum": [self.STATUS_SUCCESS, self.STATUS_FAILED, "skipped"],
                },
                "errors_item": {
                    "required": ["stage", "code", "message"],
                    "optional": ["retriable", "details"],
                },
                "meta": {
                    "required": ["schema_version", "generated_at", "duration_ms", "saved"],
                },
            },
        }

    def _run_ip_tls_probe(
        self,
        *,
        ip: str,
        timeout_tls: float,
        port_tls: int,
    ) -> Tuple[Dict[str, Any], List[Dict[str, Any]], List[Dict[str, Any]]]:
        tls_ip_result = self._safe_tls_ip_check(ip=ip, sni=None, port=port_tls, timeout=timeout_tls)
        external_candidates: List[Dict[str, Any]] = []
        wildcard_hits = 0
        cn_hits = 0
        san_hits = 0

        normalized_domains = self._domains_from_tls_result(tls_ip_result)
        for item in normalized_domains:
            domain = item["domain"]
            source_kind = item["source_kind"]
            if item.get("wildcard_source"):
                wildcard_hits += 1
            if source_kind == "ip_tls_cn":
                cn_hits += 1
            elif source_kind == "ip_tls_san":
                san_hits += 1

            external_candidates.append(
                {
                    "domain": domain,
                    "source_kind": source_kind,
                    "source_data": {
                        "probe_kind": "tls_ip",
                        "target_ip": ip,
                        "checked_at": tls_ip_result.get("checked_at") if isinstance(tls_ip_result, dict) else None,
                        "raw_value": item.get("raw_value"),
                        "wildcard_source": bool(item.get("wildcard_source")),
                    },
                    "reason": item.get("reason") or f"analyze: 裸 IP TLS 证书命中 {domain}",
                    "base_confidence": float(item.get("base_confidence") or 0.74),
                }
            )

        status = self.STATUS_SUCCESS if self._probe_ok(tls_ip_result) else self.STATUS_FAILED
        stage_errors: List[Dict[str, Any]] = []
        if not self._probe_ok(tls_ip_result):
            stage_errors.append(
                self._error(
                    stage="ip_tls_probe",
                    code="tls_ip_probe_failed",
                    message=str(tls_ip_result.get("error") or "ip tls probe failed"),
                    details={"ip": ip, "port": port_tls},
                )
            )

        context = {
            "enabled": True,
            "status": status,
            "check": tls_ip_result,
            "signals": {
                "subject_cn_candidate_count": cn_hits,
                "san_dns_candidate_count": san_hits,
                "wildcard_candidate_count": wildcard_hits,
            },
            "external_candidates": external_candidates,
            "error_count": len(stage_errors),
        }
        return context, external_candidates, stage_errors

    def _run_domain_probe(
        self,
        *,
        ip: str,
        domain: str,
        timeout_dns: float,
        timeout_http: float,
        timeout_tls: float,
        port_tls: int,
        http_path: str,
        save: bool,
    ) -> Tuple[Dict[str, Any], List[Dict[str, Any]], List[Dict[str, Any]]]:
        dns_result = self.probes.dns(domain, timeout=timeout_dns, save=save)
        http_result = self.probes.http(
            host=domain,
            https=False,
            path=http_path,
            timeout=timeout_http,
            save=save,
        )
        https_result = self.probes.http(
            host=domain,
            https=True,
            path=http_path,
            timeout=timeout_http,
            save=save,
        )
        tls_domain_result = self._safe_tls_domain_check(domain, port=port_tls)
        tls_sni_ip_result = self._safe_tls_ip_check(ip=ip, sni=domain, port=port_tls, timeout=timeout_tls)

        checks: Dict[str, Any] = {
            "dns": dns_result,
            "http": http_result,
            "https": https_result,
            "tls_domain": tls_domain_result,
            "tls_ip_sni": tls_sni_ip_result,
        }

        dns_hit = self._dns_probe_hits_ip(dns_result, ip)
        tls_domain_covered = bool(tls_domain_result.get("name_covered")) if isinstance(tls_domain_result, dict) else False
        tls_sni_hit = self._tls_result_matches_domain(tls_sni_ip_result, domain)
        http_https_ok = self._probe_ok(http_result) or self._probe_ok(https_result)

        external_candidates: List[Dict[str, Any]] = []
        if dns_hit:
            external_candidates.append(
                {
                    "domain": domain,
                    "source_kind": "domain_dns_a_aaaa",
                    "source_data": {
                        "probe_kind": "dns",
                        "target_ip": ip,
                        "checked_at": dns_result.get("checked_at") if isinstance(dns_result, dict) else None,
                    },
                    "reason": f"analyze: domain DNS 解析命中目标 IP ({domain} -> {ip})",
                    "base_confidence": 0.9,
                }
            )
        if tls_domain_covered:
            external_candidates.append(
                {
                    "domain": domain,
                    "source_kind": "domain_tls_name_covered",
                    "source_data": {
                        "probe_kind": "tls_domain",
                        "target_domain": domain,
                        "checked_at": tls_domain_result.get("checked_at") if isinstance(tls_domain_result, dict) else None,
                    },
                    "reason": f"analyze: 域名证书覆盖命中 ({domain})",
                    "base_confidence": 0.84,
                }
            )
        if tls_sni_hit:
            external_candidates.append(
                {
                    "domain": domain,
                    "source_kind": "domain_sni_cert_hit",
                    "source_data": {
                        "probe_kind": "tls_ip_sni",
                        "target_ip": ip,
                        "sni": domain,
                        "checked_at": tls_sni_ip_result.get("checked_at") if isinstance(tls_sni_ip_result, dict) else None,
                    },
                    "reason": f"analyze: IP+SNI 证书命中 ({ip} + {domain})",
                    "base_confidence": 0.86,
                }
            )
        if http_https_ok:
            external_candidates.append(
                {
                    "domain": domain,
                    "source_kind": "domain_http_probe",
                    "source_data": {
                        "probe_kind": "http/https",
                        "http_status": http_result.get("http_status") if isinstance(http_result, dict) else None,
                        "https_status": https_result.get("http_status") if isinstance(https_result, dict) else None,
                    },
                    "reason": f"analyze: 域名 HTTP/HTTPS 探测可达 ({domain})",
                    "base_confidence": 0.52,
                }
            )

        check_ok_count = len([c for c in checks.values() if self._probe_ok(c)])
        if check_ok_count == len(checks):
            probe_status = self.STATUS_SUCCESS
        elif check_ok_count == 0:
            probe_status = self.STATUS_FAILED
        else:
            probe_status = self.STATUS_PARTIAL

        stage_errors: List[Dict[str, Any]] = []
        for check_name, payload in checks.items():
            if not isinstance(payload, dict):
                stage_errors.append(
                    self._error(
                        stage="domain_probe",
                        code="check_invalid_payload",
                        message=f"{check_name} check returned invalid payload",
                        details={"check": check_name},
                    )
                )
                continue
            status = str(payload.get("status") or "").lower()
            if status in {"error", "failed"}:
                message = str(payload.get("error") or payload.get("reason") or f"{check_name} failed")
                stage_errors.append(
                    self._error(
                        stage="domain_probe",
                        code="check_failed",
                        message=message,
                        details={"check": check_name, "status": status},
                    )
                )

        context = {
            "enabled": True,
            "status": probe_status,
            "target_domain": domain,
            "checks": checks,
            "signals": {
                "dns_hit_target_ip": dns_hit,
                "tls_domain_name_covered": tls_domain_covered,
                "tls_sni_cert_hit": tls_sni_hit,
                "http_https_reachable": http_https_ok,
            },
            "external_candidates": external_candidates,
            "error_count": len(stage_errors),
        }
        return context, external_candidates, stage_errors

    def _derive_overall_status(
        self,
        *,
        has_validation_error: bool,
        discovery_status: Any,
        reconciliation_status: Any,
        has_errors: bool,
    ) -> str:
        if has_validation_error:
            return self.STATUS_FAILED
        if discovery_status == self.STATUS_FAILED:
            return self.STATUS_FAILED
        if reconciliation_status == self.STATUS_FAILED:
            return self.STATUS_PARTIAL
        if has_errors:
            return self.STATUS_PARTIAL
        return self.STATUS_SUCCESS

    def _external_candidate_kind_counts(self, rows: List[Dict[str, Any]]) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for row in rows:
            if not isinstance(row, dict):
                continue
            key = str(row.get("source_kind") or "unknown")
            counts[key] = counts.get(key, 0) + 1
        return counts

    def _error(
        self,
        *,
        stage: str,
        code: str,
        message: str,
        details: Optional[Dict[str, Any]] = None,
        retriable: Optional[bool] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "stage": stage,
            "code": code,
            "message": message,
        }
        if retriable is not None:
            payload["retriable"] = bool(retriable)
        if isinstance(details, dict) and details:
            payload["details"] = details
        return payload

    def _probe_ok(self, item: Any) -> bool:
        return isinstance(item, dict) and item.get("status") == "ok"

    def _dns_probe_hits_ip(self, dns_result: Any, ip: str) -> bool:
        if not isinstance(dns_result, dict):
            return False
        records = dns_result.get("records") if isinstance(dns_result.get("records"), list) else []
        for row in records:
            if isinstance(row, dict) and row.get("ip") == ip:
                return True
        return False

    def _safe_tls_domain_check(self, domain: str, *, port: int) -> Dict[str, Any]:
        try:
            payload = self.tls.check_domain(domain, port)
            payload.setdefault("status", "ok")
            return payload
        except Exception as exc:  # noqa: BLE001
            return {
                "status": "error",
                "target_domain": domain,
                "error": str(exc),
                "checked_at": utc_now_iso(),
            }

    def _safe_tls_ip_check(self, *, ip: str, sni: Optional[str], port: int, timeout: float) -> Dict[str, Any]:
        del timeout  # 预留参数，后续可扩展到 tls service timeout
        try:
            payload = self.tls.inspect_ip(ip, port, sni)
            payload.setdefault("status", "ok")
            return payload
        except Exception as exc:  # noqa: BLE001
            return {
                "status": "error",
                "target_ip": ip,
                "sni": sni,
                "error": str(exc),
                "checked_at": utc_now_iso(),
            }

    def _tls_result_matches_domain(self, tls_result: Any, domain: str) -> bool:
        if not isinstance(tls_result, dict):
            return False

        cn = tls_result.get("subject_cn")
        if isinstance(cn, str) and self._domain_match(domain, cn):
            return True

        sans = tls_result.get("san_dns") if isinstance(tls_result.get("san_dns"), list) else []
        for san in sans:
            if isinstance(san, str) and self._domain_match(domain, san):
                return True
        return False

    def _domains_from_tls_result(self, tls_result: Any) -> List[Dict[str, Any]]:
        if not isinstance(tls_result, dict):
            return []

        seen: set[tuple[str, str]] = set()
        rows: List[Dict[str, Any]] = []

        def add(raw_value: str, source_kind: str, base_confidence: float, reason_prefix: str) -> None:
            normalized = self._normalize_domain(raw_value)
            wildcard_source = False
            emit_domain = normalized
            if isinstance(raw_value, str) and raw_value.strip().startswith("*."):
                wildcard_source = True
                wildcard_base = raw_value.strip()[2:]
                emit_domain = self._normalize_domain(wildcard_base)
            if not emit_domain:
                return
            key = (emit_domain, source_kind)
            if key in seen:
                return
            seen.add(key)
            reason = f"{reason_prefix} {raw_value}"
            if wildcard_source:
                reason += f"，归一化为根域名 {emit_domain}"
            rows.append(
                {
                    "domain": emit_domain,
                    "raw_value": raw_value,
                    "wildcard_source": wildcard_source,
                    "source_kind": source_kind,
                    "base_confidence": base_confidence,
                    "reason": reason,
                }
            )

        cn = tls_result.get("subject_cn")
        if isinstance(cn, str):
            add(cn, "ip_tls_cn", 0.82, "analyze: 裸 IP TLS 证书 CN 命中")

        sans = tls_result.get("san_dns") if isinstance(tls_result.get("san_dns"), list) else []
        for san in sans:
            if isinstance(san, str):
                add(san, "ip_tls_san", 0.86, "analyze: 裸 IP TLS 证书 SAN 命中")

        return rows

    def _domain_match(self, domain: str, pattern: str) -> bool:
        d = str(domain).strip().lower().rstrip(".")
        p = str(pattern).strip().lower().rstrip(".")
        if not d or not p:
            return False
        if p == d:
            return True
        if p.startswith("*."):
            base = p[2:]
            return d.endswith(f".{base}")
        return False

    def _normalize_domain(self, domain: str) -> Optional[str]:
        d = str(domain or "").strip().lower().rstrip(".")
        if not d or len(d) > 253:
            return None
        if "." not in d:
            return None
        if self._looks_like_ip(d):
            return None
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]", d):
            return None
        labels = d.split(".")
        for label in labels:
            if not label or len(label) > 63:
                return None
            if label.startswith("-") or label.endswith("-"):
                return None
        return d

    def _normalize_ip(self, value: Any) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
        try:
            normalized = str(ipaddress.ip_address(str(value).strip()))
            return normalized, None
        except Exception:  # noqa: BLE001
            return None, self._error(
                stage="input",
                code="invalid_ip",
                message=f"invalid ip: {value}",
                details={"ip": value},
            )

    def _looks_like_ip(self, value: str) -> bool:
        try:
            ipaddress.ip_address(value)
            return True
        except ValueError:
            return False


class BatchService:
    def __init__(
        self,
        store: AssetStore,
        asset_service: AssetService,
        asn_service: AsnService,
        probe_service: ProbeService,
        external_importer: Optional[ExternalAssetImporterService] = None,
    ) -> None:
        self.store = store
        self.asset_service = asset_service
        self.asn_service = asn_service
        self.probe_service = probe_service
        self.external_importer = external_importer or ExternalAssetImporterService(store)

    def import_assets(self, path: Path, *, owner: str = "self", notes: str = "") -> Dict[str, Any]:
        ext = path.suffix.lower()
        if ext == ".json":
            rows = self._load_json_rows(path)
            fmt = "json"
        elif ext == ".csv":
            rows = self._load_csv_rows(path)
            fmt = "csv"
        else:
            raise ValueError("Unsupported input format. Use .json or .csv")

        summary = {
            "status": "ok",
            "operation": "batch_import",
            "format": fmt,
            "source": str(path.resolve()),
            "started_at": utc_now_iso(),
            "total": len(rows),
            "success": 0,
            "failed": 0,
            "created": 0,
            "updated": 0,
            "unchanged": 0,
            "details": [],
        }

        normalized_assets: List[Dict[str, Any]] = []
        for idx, row in enumerate(rows):
            try:
                parsed = self._normalize_asset_row(row, owner=owner, notes=notes)
                normalized_assets.append(parsed)
                summary["success"] += 1
            except Exception as exc:  # noqa: BLE001
                summary["failed"] += 1
                summary["details"].append({"index": idx, "row": row, "reason": str(exc)})

        if normalized_assets:
            upsert_result = self.store.bulk_upsert_assets(normalized_assets)
            summary["created"] = len([x for x in upsert_result.get("outcomes", []) if x.get("action") == "created"])
            summary["updated"] = len([x for x in upsert_result.get("outcomes", []) if x.get("action") == "updated"])
            summary["unchanged"] = len([x for x in upsert_result.get("outcomes", []) if x.get("action") == "unchanged"])
            summary["dedupe"] = {
                "duplicate_collapsed_in_store": upsert_result.get("duplicate_collapsed", 0)
            }

        summary["finished_at"] = utc_now_iso()
        self.store.add_batch_run(summary)
        return summary

    def import_external_assets(
        self,
        config_path: Path,
        *,
        dry_run: bool = False,
        max_errors: int = 50,
    ) -> Dict[str, Any]:
        return self.external_importer.import_from_config(
            config_path,
            dry_run=dry_run,
            max_errors=max_errors,
        )

    def run_all(
        self,
        *,
        asn_source: Optional[str] = None,
        asn_provider: Optional[str] = None,
        asn_force: bool = False,
        probe_kinds: Optional[List[str]] = None,
        batch_label: Optional[str] = None,
        asn_concurrency: int = 4,
        probe_concurrency: int = 4,
        asn_max_retries: int = 1,
        probe_max_retries: int = 1,
        backoff_seconds: float = 0.5,
        backoff_multiplier: float = 2.0,
        max_backoff_seconds: float = 8.0,
        asn_attempt_timeout_seconds: Optional[float] = None,
        probe_attempt_timeout_seconds: Optional[float] = None,
    ) -> Dict[str, Any]:
        asn_summary = self.asn_service.enrich_ip_assets_batch(
            source_name=asn_source,
            provider=asn_provider,
            only_missing=not asn_force,
            batch_label=batch_label,
            concurrency=asn_concurrency,
            max_retries=asn_max_retries,
            backoff_seconds=backoff_seconds,
            backoff_multiplier=backoff_multiplier,
            max_backoff_seconds=max_backoff_seconds,
            attempt_timeout_seconds=asn_attempt_timeout_seconds,
        )
        probe_summary = self.probe_service.run_batch(
            kinds=probe_kinds or ["dns", "ptr", "http", "https-proxy"],
            batch_label=batch_label,
            concurrency=probe_concurrency,
            max_retries=probe_max_retries,
            backoff_seconds=backoff_seconds,
            backoff_multiplier=backoff_multiplier,
            max_backoff_seconds=max_backoff_seconds,
            attempt_timeout_seconds=probe_attempt_timeout_seconds,
        )

        aggregate = {
            "status": "ok",
            "operation": "batch_run_all",
            "label": batch_label,
            "asn": {
                "success": asn_summary.get("success", 0),
                "failed": asn_summary.get("failed", 0),
                "skipped": asn_summary.get("skipped", 0),
            },
            "probe": {
                "success": probe_summary.get("success", 0),
                "failed": probe_summary.get("failed", 0),
                "skipped": probe_summary.get("skipped", 0),
            },
            "started_at": min(asn_summary.get("started_at"), probe_summary.get("started_at")),
            "finished_at": max(asn_summary.get("finished_at"), probe_summary.get("finished_at")),
            "refs": [asn_summary, probe_summary],
        }
        self.store.add_batch_run(aggregate)
        return aggregate

    def list_runs(self) -> List[Dict[str, Any]]:
        return self.store.list_batch_runs()

    def list_import_jobs(self) -> List[Dict[str, Any]]:
        return self.store.list_import_jobs()

    def _load_json_rows(self, path: Path) -> List[Dict[str, Any]]:
        with path.open("r", encoding="utf-8") as f:
            payload = json.load(f)

        if isinstance(payload, list):
            rows = payload
        elif isinstance(payload, dict) and isinstance(payload.get("assets"), list):
            rows = payload["assets"]
        else:
            raise ValueError("JSON must be a list or an object with assets[]")

        normalized = []
        for row in rows:
            if isinstance(row, dict):
                normalized.append(dict(row))
        return normalized

    def _load_csv_rows(self, path: Path) -> List[Dict[str, Any]]:
        rows: List[Dict[str, Any]] = []
        with path.open("r", encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            if not reader.fieldnames:
                return rows
            for row in reader:
                rows.append({k: (v.strip() if isinstance(v, str) else v) for k, v in row.items()})
        return rows

    def _normalize_asset_row(self, row: Dict[str, Any], *, owner: str, notes: str) -> Dict[str, Any]:
        kind = (row.get("type") or "").strip().lower()

        domain = (row.get("domain") or row.get("value") or "").strip()
        ip_value = (row.get("ip") or row.get("value") or "").strip()
        endpoint = (row.get("proxy_endpoint") or row.get("endpoint") or row.get("value") or "").strip()

        if kind in {"domain", "ip", "proxy_endpoint"}:
            pass
        elif domain and "." in domain and ":" not in domain and not _looks_like_ip(domain):
            kind = "domain"
        elif ip_value and _looks_like_ip(ip_value):
            kind = "ip"
        elif endpoint and ":" in endpoint:
            kind = "proxy_endpoint"
        else:
            raise ValueError("cannot infer asset type; provide type/domain/ip/proxy_endpoint")

        entry_owner = (row.get("owner") or owner or "self").strip() or "self"
        entry_notes = (row.get("notes") or notes or "").strip()

        if kind == "domain":
            value = (row.get("domain") or row.get("value") or "").strip()
            if not value:
                raise ValueError("domain is required")
            port = _to_int(row.get("port"), default=443)
            return {
                "type": "domain",
                "value": value,
                "port": port,
                "owner": entry_owner,
                "notes": entry_notes,
                "source": "batch_import",
                "checked_at": utc_now_iso(),
            }

        if kind == "ip":
            value = (row.get("ip") or row.get("value") or "").strip()
            ipaddress.ip_address(value)
            port = _to_int(row.get("port"), default=443)
            sni = (row.get("sni") or "").strip() or None
            return {
                "type": "ip",
                "value": value,
                "port": port,
                "sni": sni,
                "owner": entry_owner,
                "notes": entry_notes,
                "source": "batch_import",
                "checked_at": utc_now_iso(),
            }

        value = (row.get("proxy_endpoint") or row.get("endpoint") or row.get("value") or "").strip()
        host, port = _parse_proxy_endpoint(value)
        default_target_host = (row.get("default_target_host") or "").strip() or None
        default_target_port = _to_int(row.get("default_target_port"), default=None)
        return {
            "type": "proxy_endpoint",
            "value": f"{host}:{port}",
            "host": host,
            "port": port,
            "owner": entry_owner,
            "notes": entry_notes,
            "default_target_host": default_target_host,
            "default_target_port": default_target_port,
            "source": "batch_import",
            "checked_at": utc_now_iso(),
        }


def _to_int(value: Any, default: Optional[int]) -> Optional[int]:
    if value is None:
        return default
    if isinstance(value, int):
        return value
    raw = str(value).strip()
    if not raw:
        return default
    return int(raw)


def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _parse_proxy_endpoint(endpoint: str) -> Tuple[str, int]:
    raw = endpoint.strip()
    if not raw:
        raise ValueError("proxy endpoint is empty")

    if raw.startswith("[") and "]" in raw:
        host_end = raw.find("]")
        host = raw[1:host_end]
        remain = raw[host_end + 1 :]
        if not remain.startswith(":"):
            raise ValueError(f"invalid proxy endpoint (expect [IPv6]:port): {endpoint}")
        port_raw = remain[1:]
    else:
        if raw.count(":") >= 2:
            raise ValueError(f"invalid proxy endpoint (IPv6 must use [addr]:port): {endpoint}")
        if ":" not in raw:
            raise ValueError(f"invalid proxy endpoint (missing port): {endpoint}")
        host, port_raw = raw.rsplit(":", 1)

    host = host.strip()
    if not host:
        raise ValueError(f"invalid proxy endpoint (empty host): {endpoint}")

    try:
        port = int(port_raw)
    except ValueError as exc:
        raise ValueError(f"invalid proxy endpoint port: {endpoint}") from exc

    if port < 1 or port > 65535:
        raise ValueError(f"invalid proxy endpoint port range: {endpoint}")

    return host, port


class ProxyAssetService:
    """Facade-style service layer for CLI now and Web/API later."""

    def __init__(self, store_path: Path) -> None:
        self.store = AssetStore(store_path)
        self.tls = TlsService()
        self.assets = AssetService(self.store, self.tls)
        self.asn = AsnService(self.store)
        self.passive = PassiveEnrichmentService(self.store)
        self.probes = ProbeService(self.store)
        self.discovery = DomainDiscoveryService(self.store, self.asn)
        self.analysis = AnalysisService(self.store, self.probes, self.tls, self.discovery)
        self.importer = ExternalAssetImporterService(self.store)
        self.batch = BatchService(self.store, self.assets, self.asn, self.probes, self.importer)
