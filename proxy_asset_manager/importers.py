from __future__ import annotations

import ipaddress
import json
import os
import uuid
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .store import AssetStore, utc_now_iso


class ImportAdapter(ABC):
    @abstractmethod
    def fetch_records(self, pagination_cfg: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        raise NotImplementedError


@dataclass
class HttpJsonImportAdapter(ImportAdapter):
    config: Dict[str, Any]

    def fetch_records(self, pagination_cfg: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        request_cfg = self.config.get("request") if isinstance(self.config.get("request"), dict) else {}
        method = str(request_cfg.get("method") or "GET").upper()
        base_url = str(request_cfg.get("url") or "").strip()
        if not base_url:
            raise ValueError("adapter.request.url is required for http_json")

        timeout = float(request_cfg.get("timeout_seconds") or 10)
        headers: Dict[str, str] = {}
        raw_headers = request_cfg.get("headers")
        if isinstance(raw_headers, dict):
            for k, v in raw_headers.items():
                if k is None or v is None:
                    continue
                headers[str(k)] = str(v)

        self._apply_auth_header(headers, request_cfg.get("auth"))

        body_json_template = request_cfg.get("body_json") if isinstance(request_cfg.get("body_json"), dict) else None

        pagination = pagination_cfg if isinstance(pagination_cfg, dict) else {}
        enabled = bool(pagination.get("enabled"))
        mode = str(pagination.get("mode") or "next_page_url").strip().lower()
        max_pages = int(pagination.get("max_pages") or 100)
        if max_pages < 1:
            max_pages = 1

        records_path = self.config.get("records_path")
        all_records: List[Dict[str, Any]] = []

        current_page = int(pagination.get("start_page") or 1)
        page_size = pagination.get("page_size")
        next_url: Optional[str] = base_url

        for page_index in range(1, max_pages + 1):
            if page_index > 1 and not enabled:
                break

            if mode == "next_page_url":
                if not next_url:
                    break
                request_url = next_url
                request_body_json = body_json_template
            elif mode == "page_size":
                request_url = _append_query_params(
                    base_url,
                    {
                        str(pagination.get("page_param") or "page"): current_page,
                        str(pagination.get("size_param") or "size"): page_size,
                    },
                )
                request_body_json = body_json_template
            else:
                raise ValueError(f"unsupported pagination mode: {mode}")

            payload = self._request_json(
                method=method,
                url=request_url,
                timeout=timeout,
                headers=headers,
                body_json=request_body_json,
            )

            records = _extract_records(payload, records_path)
            normalized_records = [_to_dict_record(item) for item in records if isinstance(item, (dict, str, int, float, bool, list))]
            all_records.extend(normalized_records)

            if not enabled:
                break

            if mode == "next_page_url":
                next_url = _extract_next_page_url(payload, pagination)
                if not next_url:
                    break
            elif mode == "page_size":
                has_more = _infer_has_more_page_size(
                    payload,
                    normalized_records,
                    page_size,
                    pagination,
                    current_page=current_page,
                )
                if not has_more:
                    break
                current_page += 1

        return all_records

    def _request_json(
        self,
        *,
        method: str,
        url: str,
        timeout: float,
        headers: Dict[str, str],
        body_json: Optional[Dict[str, Any]],
    ) -> Any:
        req_headers = dict(headers)
        body_data: Optional[bytes] = None
        if method in {"POST", "PUT", "PATCH"} and body_json is not None:
            body_data = json.dumps(body_json, ensure_ascii=False).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")

        req = urllib.request.Request(url=url, method=method, data=body_data)
        for key, value in req_headers.items():
            req.add_header(key, value)

        with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310
            charset = resp.headers.get_content_charset() or "utf-8"
            return json.loads(resp.read().decode(charset, errors="replace"))

    def _apply_auth_header(self, headers: Dict[str, str], auth_cfg: Any) -> None:
        if not isinstance(auth_cfg, dict):
            return

        auth_type = str(auth_cfg.get("type") or "").strip().lower()
        if not auth_type:
            return

        if auth_type == "bearer":
            token = _read_secret_value(auth_cfg, key="token", env_key="token_env")
            headers["Authorization"] = f"Bearer {token}"
            return

        if auth_type == "header":
            header_name = str(auth_cfg.get("name") or "").strip()
            if not header_name:
                raise ValueError("adapter.request.auth.name is required when auth.type=header")
            header_value = _read_secret_value(auth_cfg, key="value", env_key="value_env")
            headers[header_name] = header_value
            return

        raise ValueError(f"unsupported auth type: {auth_type}")


@dataclass
class LocalJsonImportAdapter(ImportAdapter):
    config: Dict[str, Any]

    def fetch_records(self, pagination_cfg: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        path_value = str(self.config.get("path") or "").strip()
        if not path_value:
            raise ValueError("adapter.path is required for local_json")

        source_path = Path(path_value).expanduser().resolve()
        if not source_path.exists():
            raise FileNotFoundError(source_path)

        with source_path.open("r", encoding="utf-8") as f:
            payload = json.load(f)

        records = _extract_records(payload, self.config.get("records_path"))
        return [_to_dict_record(item) for item in records if isinstance(item, (dict, str, int, float, bool, list))]


class ExternalAssetImporterService:
    """Generic importer/adaptor layer for authorized external asset data."""

    def __init__(self, store: AssetStore) -> None:
        self.store = store

    def import_from_config(self, config_path: Path, *, dry_run: bool = False, max_errors: int = 50) -> Dict[str, Any]:
        with config_path.open("r", encoding="utf-8") as f:
            cfg = json.load(f)

        if not isinstance(cfg, dict):
            raise ValueError("importer config must be a JSON object")

        policy = cfg.get("policy") if isinstance(cfg.get("policy"), dict) else {}
        if policy.get("authorized_only") is False:
            raise ValueError("policy.authorized_only must not be false")

        adapter_cfg = cfg.get("adapter") if isinstance(cfg.get("adapter"), dict) else {}
        mapping = cfg.get("mapping") if isinstance(cfg.get("mapping"), dict) else {}
        pagination = cfg.get("pagination") if isinstance(cfg.get("pagination"), dict) else {}
        adapter = _build_adapter(adapter_cfg)

        import_job_id = f"imp-{uuid.uuid4().hex[:12]}"
        started_at = utc_now_iso()
        records = adapter.fetch_records(pagination_cfg=pagination)

        summary: Dict[str, Any] = {
            "status": "ok",
            "operation": "external_asset_import",
            "import_job_id": import_job_id,
            "importer": str(cfg.get("name") or "unnamed"),
            "adapter": {
                "type": adapter_cfg.get("type"),
                "records_path": adapter_cfg.get("records_path"),
            },
            "pagination": {
                "enabled": bool(pagination.get("enabled")),
                "mode": pagination.get("mode") if isinstance(pagination.get("mode"), str) else None,
                "max_pages": pagination.get("max_pages") if pagination else None,
            },
            "policy": {
                "authorized_only": policy.get("authorized_only", True),
                "passive_collection_only": policy.get("passive_collection_only", True),
            },
            "source": str(config_path.resolve()),
            "started_at": started_at,
            "dry_run": dry_run,
            "total_fetched": len(records),
            "mapped": 0,
            "imported": 0,
            "failed": 0,
            "created": 0,
            "updated": 0,
            "unchanged": 0,
            "errors": [],
            "preview": [],
        }

        error_reason_counter: Dict[str, int] = {}
        mapped_assets: List[Dict[str, Any]] = []
        identity_seen: set = set()
        duplicate_in_payload = 0

        for idx, record in enumerate(records):
            try:
                mapped_row = _map_record(record, mapping)
                asset = _normalize_asset_row(mapped_row)
                summary["mapped"] += 1

                identity = (asset.get("type"), asset.get("value"))
                if identity in identity_seen:
                    duplicate_in_payload += 1
                else:
                    identity_seen.add(identity)

                mapped_assets.append(asset)
                if dry_run and len(summary["preview"]) < 20:
                    summary["preview"].append(asset)
            except Exception as exc:  # noqa: BLE001
                reason = str(exc)
                summary["failed"] += 1
                error_reason_counter[reason] = error_reason_counter.get(reason, 0) + 1
                if len(summary["errors"]) < max_errors:
                    summary["errors"].append(
                        {
                            "index": idx,
                            "reason": reason,
                            "record": _clip_record(record),
                        }
                    )

        if not dry_run and mapped_assets:
            upsert_result = self.store.bulk_upsert_assets(mapped_assets)
            summary["imported"] = len(upsert_result.get("outcomes", []))
            summary["created"] = len([x for x in upsert_result.get("outcomes", []) if x.get("action") == "created"])
            summary["updated"] = len([x for x in upsert_result.get("outcomes", []) if x.get("action") == "updated"])
            summary["unchanged"] = len([x for x in upsert_result.get("outcomes", []) if x.get("action") == "unchanged"])
            summary["dedupe"] = {
                "duplicate_in_payload": duplicate_in_payload,
                "duplicate_collapsed_in_store": upsert_result.get("duplicate_collapsed", 0),
            }
        else:
            summary["imported"] = len(mapped_assets)
            summary["created"] = len(mapped_assets)
            summary["updated"] = 0
            summary["unchanged"] = 0
            summary["dedupe"] = {
                "duplicate_in_payload": duplicate_in_payload,
                "duplicate_collapsed_in_store": 0,
            }

        summary["finished_at"] = utc_now_iso()
        summary["error_summary"] = [
            {"reason": reason, "count": count}
            for reason, count in sorted(error_reason_counter.items(), key=lambda x: x[1], reverse=True)
        ]
        summary["result_overview"] = {
            "mode": "dry_run" if dry_run else "commit",
            "fetched": summary["total_fetched"],
            "mapped": summary["mapped"],
            "created": summary["created"],
            "updated": summary["updated"],
            "unchanged": summary["unchanged"],
            "failed": summary["failed"],
        }

        if summary["failed"] > 0:
            has_effective_import = (summary["created"] + summary["updated"] + summary["unchanged"]) > 0
            summary["status"] = "partial" if has_effective_import else "failed"

        self.store.add_import_job(
            {
                "import_job_id": import_job_id,
                "status": summary["status"],
                "importer": summary["importer"],
                "dry_run": dry_run,
                "source": summary["source"],
                "started_at": started_at,
                "finished_at": summary.get("finished_at"),
                "summary": {
                    "fetched": summary["total_fetched"],
                    "mapped": summary["mapped"],
                    "failed": summary["failed"],
                    "created": summary["created"],
                    "updated": summary["updated"],
                    "unchanged": summary["unchanged"],
                },
            }
        )

        if not dry_run:
            self.store.add_batch_run(summary)

        return summary


def _build_adapter(adapter_cfg: Dict[str, Any]) -> ImportAdapter:
    adapter_type = str(adapter_cfg.get("type") or "").strip().lower()
    if adapter_type == "http_json":
        return HttpJsonImportAdapter(adapter_cfg)
    if adapter_type == "local_json":
        return LocalJsonImportAdapter(adapter_cfg)
    raise ValueError("adapter.type must be one of: http_json, local_json")


def _extract_records(payload: Any, records_path: Any) -> List[Any]:
    if records_path:
        values = _path_get_all(payload, str(records_path))
        if len(values) == 1 and isinstance(values[0], list):
            return list(values[0])
        return values

    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict) and isinstance(payload.get("assets"), list):
        return payload["assets"]
    if isinstance(payload, dict) and isinstance(payload.get("items"), list):
        return payload["items"]
    return [payload]


def _map_record(record: Any, mapping: Dict[str, Any]) -> Dict[str, Any]:
    if isinstance(record, dict):
        src = record
    else:
        src = {"value": record}

    def pick(field: str) -> Any:
        path_key = f"{field}_path"
        if isinstance(mapping.get(path_key), str) and mapping.get(path_key):
            values = _path_get_all(src, str(mapping[path_key]))
            return values[0] if values else None
        if field in mapping:
            return mapping.get(field)
        return None

    mapped: Dict[str, Any] = {}
    for key in (
        "type",
        "domain",
        "ip",
        "proxy_endpoint",
        "endpoint",
        "value",
        "port",
        "sni",
        "owner",
        "notes",
        "default_target_host",
        "default_target_port",
    ):
        value = pick(key)
        if value is not None:
            mapped[key] = value

    if "owner" not in mapped:
        mapped["owner"] = "self"
    if "notes" not in mapped:
        mapped["notes"] = "external_import"

    return mapped


def _normalize_asset_row(row: Dict[str, Any]) -> Dict[str, Any]:
    kind = str(row.get("type") or "").strip().lower()

    domain = str(row.get("domain") or row.get("value") or "").strip()
    ip_value = str(row.get("ip") or row.get("value") or "").strip()
    endpoint = str(row.get("proxy_endpoint") or row.get("endpoint") or row.get("value") or "").strip()

    if kind not in {"domain", "ip", "proxy_endpoint"}:
        if domain and "." in domain and ":" not in domain and not _looks_like_ip(domain):
            kind = "domain"
        elif ip_value and _looks_like_ip(ip_value):
            kind = "ip"
        elif endpoint and ":" in endpoint:
            kind = "proxy_endpoint"
        else:
            raise ValueError("cannot infer asset type from mapped record")

    entry_owner = str(row.get("owner") or "self").strip() or "self"
    entry_notes = str(row.get("notes") or "external_import").strip()

    if kind == "domain":
        value = str(row.get("domain") or row.get("value") or "").strip()
        if not value:
            raise ValueError("domain is required")
        return {
            "type": "domain",
            "value": value,
            "port": _to_int(row.get("port"), default=443),
            "owner": entry_owner,
            "notes": entry_notes,
            "source": "external_import",
            "checked_at": utc_now_iso(),
        }

    if kind == "ip":
        value = str(row.get("ip") or row.get("value") or "").strip()
        ipaddress.ip_address(value)
        sni = str(row.get("sni") or "").strip() or None
        return {
            "type": "ip",
            "value": value,
            "port": _to_int(row.get("port"), default=443),
            "sni": sni,
            "owner": entry_owner,
            "notes": entry_notes,
            "source": "external_import",
            "checked_at": utc_now_iso(),
        }

    value = str(row.get("proxy_endpoint") or row.get("endpoint") or row.get("value") or "").strip()
    host, port = _parse_proxy_endpoint(value)
    return {
        "type": "proxy_endpoint",
        "value": f"{host}:{port}",
        "host": host,
        "port": port,
        "owner": entry_owner,
        "notes": entry_notes,
        "default_target_host": str(row.get("default_target_host") or "").strip() or None,
        "default_target_port": _to_int(row.get("default_target_port"), default=None),
        "source": "external_import",
        "checked_at": utc_now_iso(),
    }


def _path_get_all(data: Any, path: str) -> List[Any]:
    tokens = _parse_path(path)
    if not tokens:
        return [data]

    current: List[Any] = [data]
    for token in tokens:
        next_items: List[Any] = []
        for item in current:
            if token == "*":
                if isinstance(item, list):
                    next_items.extend(item)
                continue
            if isinstance(token, int):
                if isinstance(item, list) and 0 <= token < len(item):
                    next_items.append(item[token])
                continue
            if isinstance(item, dict) and token in item:
                next_items.append(item[token])
        current = next_items
    return current


def _parse_path(path: str) -> List[Any]:
    raw = path.strip()
    if not raw:
        return []

    normalized = raw.replace("[\"", ".").replace("\"]", "")
    normalized = normalized.replace("['", ".").replace("']", "")
    normalized = normalized.replace("[", ".[").replace("]", "]")

    parts: List[str] = []
    for chunk in normalized.split("."):
        chunk = chunk.strip()
        if not chunk:
            continue
        parts.append(chunk)

    tokens: List[Any] = []
    for part in parts:
        if part == "[*]":
            tokens.append("*")
            continue
        if part.startswith("[") and part.endswith("]"):
            inner = part[1:-1].strip()
            if inner == "*":
                tokens.append("*")
            elif inner.isdigit():
                tokens.append(int(inner))
            else:
                tokens.append(inner)
            continue
        if "[" in part and part.endswith("]"):
            key, idx_part = part.split("[", 1)
            key = key.strip()
            idx_inner = idx_part[:-1].strip()
            if key:
                tokens.append(key)
            if idx_inner == "*":
                tokens.append("*")
            elif idx_inner.isdigit():
                tokens.append(int(idx_inner))
            else:
                tokens.append(idx_inner)
            continue
        tokens.append(part)
    return tokens


def _append_query_params(url: str, params: Dict[str, Any]) -> str:
    parsed = urllib.parse.urlparse(url)
    current = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    for key, value in params.items():
        if value is None:
            continue
        current[str(key)] = [str(value)]
    query = urllib.parse.urlencode(current, doseq=True)
    return urllib.parse.urlunparse(parsed._replace(query=query))


def _extract_next_page_url(payload: Any, pagination: Dict[str, Any]) -> Optional[str]:
    next_path = str(pagination.get("next_path") or "next").strip()
    values = _path_get_all(payload, next_path)
    for value in values:
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _infer_has_more_page_size(
    payload: Any,
    normalized_records: List[Dict[str, Any]],
    page_size: Any,
    pagination: Dict[str, Any],
    *,
    current_page: int,
) -> bool:
    if isinstance(page_size, int) and page_size > 0:
        if len(normalized_records) < page_size:
            return False

    has_more_path = pagination.get("has_more_path")
    if isinstance(has_more_path, str) and has_more_path.strip():
        values = _path_get_all(payload, has_more_path.strip())
        for value in values:
            if isinstance(value, bool):
                return value
            if isinstance(value, (int, float)):
                return bool(value)
            if isinstance(value, str):
                lowered = value.strip().lower()
                if lowered in {"1", "true", "yes", "y"}:
                    return True
                if lowered in {"0", "false", "no", "n"}:
                    return False

    total_pages_path = pagination.get("total_pages_path")
    if isinstance(total_pages_path, str) and total_pages_path.strip():
        values = _path_get_all(payload, total_pages_path.strip())
        for value in values:
            try:
                return int(value) > int(current_page)
            except (TypeError, ValueError):
                continue

    return len(normalized_records) > 0


def _read_secret_value(cfg: Dict[str, Any], *, key: str, env_key: str) -> str:
    inline = cfg.get(key)
    if inline is not None and str(inline).strip():
        return str(inline).strip()

    env_name = cfg.get(env_key)
    if env_name is None:
        raise ValueError(f"auth.{key} or auth.{env_key} is required")

    value = os.getenv(str(env_name))
    if not value:
        raise ValueError(f"environment variable not set: {env_name}")
    return value


def _to_dict_record(value: Any) -> Dict[str, Any]:
    if isinstance(value, dict):
        return dict(value)
    return {"value": value}


def _clip_record(record: Any) -> Any:
    try:
        text = json.dumps(record, ensure_ascii=False)
    except TypeError:
        text = str(record)

    if len(text) > 1000:
        text = text[:1000] + "..."

    try:
        return json.loads(text)
    except Exception:  # noqa: BLE001
        return text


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


__all__ = [
    "ExternalAssetImporterService",
    "ImportAdapter",
    "HttpJsonImportAdapter",
    "LocalJsonImportAdapter",
]
