from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _json_clone(value: Any) -> Any:
    return json.loads(json.dumps(value, ensure_ascii=False))


@dataclass
class AssetStore:
    path: Path

    def __post_init__(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            self._write(
                {
                    "assets": [],
                    "asn_sources": [],
                    "probes": [],
                    "batch_runs": [],
                    "discoveries": [],
                    "reconciliations": [],
                    "reconciliation_feedbacks": [],
                    "asset_relations": [],
                    "discovery_rules": {},
                    "discovery_rule_versions": [],
                    "import_jobs": [],
                    "passive_sources": [],
                    "analyses": [],
                }
            )

    def _normalize(self, data: Dict[str, Any]) -> Dict[str, Any]:
        if "assets" not in data or not isinstance(data["assets"], list):
            raise ValueError(f"Invalid store format in {self.path}: missing assets[]")
        if "asn_sources" not in data:
            data["asn_sources"] = []
        if not isinstance(data["asn_sources"], list):
            raise ValueError(f"Invalid store format in {self.path}: asn_sources must be []")
        if "probes" not in data:
            data["probes"] = []
        if not isinstance(data["probes"], list):
            raise ValueError(f"Invalid store format in {self.path}: probes must be []")
        if "batch_runs" not in data:
            data["batch_runs"] = []
        if not isinstance(data["batch_runs"], list):
            raise ValueError(f"Invalid store format in {self.path}: batch_runs must be []")
        if "discoveries" not in data:
            data["discoveries"] = []
        if not isinstance(data["discoveries"], list):
            raise ValueError(f"Invalid store format in {self.path}: discoveries must be []")
        if "reconciliations" not in data:
            data["reconciliations"] = []
        if not isinstance(data["reconciliations"], list):
            raise ValueError(f"Invalid store format in {self.path}: reconciliations must be []")
        if "reconciliation_feedbacks" not in data:
            data["reconciliation_feedbacks"] = []
        if not isinstance(data["reconciliation_feedbacks"], list):
            raise ValueError(f"Invalid store format in {self.path}: reconciliation_feedbacks must be []")
        if "asset_relations" not in data:
            data["asset_relations"] = []
        if not isinstance(data["asset_relations"], list):
            raise ValueError(f"Invalid store format in {self.path}: asset_relations must be []")
        if "discovery_rules" not in data:
            data["discovery_rules"] = {}
        if not isinstance(data["discovery_rules"], dict):
            raise ValueError(f"Invalid store format in {self.path}: discovery_rules must be {{}}")
        if "discovery_rule_versions" not in data:
            data["discovery_rule_versions"] = []
        if not isinstance(data["discovery_rule_versions"], list):
            raise ValueError(f"Invalid store format in {self.path}: discovery_rule_versions must be []")
        if "import_jobs" not in data:
            data["import_jobs"] = []
        if not isinstance(data["import_jobs"], list):
            raise ValueError(f"Invalid store format in {self.path}: import_jobs must be []")
        if "passive_sources" not in data:
            data["passive_sources"] = []
        if not isinstance(data["passive_sources"], list):
            raise ValueError(f"Invalid store format in {self.path}: passive_sources must be []")
        if "analyses" not in data:
            data["analyses"] = []
        if not isinstance(data["analyses"], list):
            raise ValueError(f"Invalid store format in {self.path}: analyses must be []")
        return data

    def _read(self) -> Dict[str, Any]:
        with self.path.open("r", encoding="utf-8") as f:
            data = json.load(f)
        return self._normalize(data)

    def _write(self, data: Dict[str, Any]) -> None:
        data = self._normalize(data)
        with self.path.open("w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)

    def add_asset(self, item: Dict[str, Any]) -> Dict[str, Any]:
        data = self._read()
        item = dict(item)
        item.setdefault("created_at", utc_now_iso())
        data["assets"].append(item)
        self._write(data)
        return item

    def bulk_upsert_assets(self, items: List[Dict[str, Any]]) -> Dict[str, Any]:
        data = self._read()
        existing_assets = data["assets"]

        deduped_assets: List[Dict[str, Any]] = []
        key_to_idx: Dict[tuple, int] = {}
        duplicate_collapsed = 0

        for asset in existing_assets:
            key = self._asset_identity(asset)
            if key is None:
                deduped_assets.append(dict(asset))
                continue
            if key not in key_to_idx:
                key_to_idx[key] = len(deduped_assets)
                deduped_assets.append(dict(asset))
                continue

            duplicate_collapsed += 1
            idx = key_to_idx[key]
            merged = dict(deduped_assets[idx])
            merged.update(dict(asset))
            merged.setdefault("created_at", deduped_assets[idx].get("created_at") or utc_now_iso())
            merged["updated_at"] = utc_now_iso()
            deduped_assets[idx] = merged

        outcomes: List[Dict[str, Any]] = []

        for raw_item in items:
            item = dict(raw_item)
            key = self._asset_identity(item)
            if key is None:
                entry = dict(item)
                entry.setdefault("created_at", utc_now_iso())
                deduped_assets.append(entry)
                outcomes.append(
                    {
                        "action": "created",
                        "type": entry.get("type"),
                        "value": entry.get("value"),
                    }
                )
                continue

            if key in key_to_idx:
                idx = key_to_idx[key]
                existing = dict(deduped_assets[idx])
                merged = dict(existing)
                merged.update(item)
                merged.setdefault("created_at", existing.get("created_at") or utc_now_iso())

                action = "unchanged"
                if not self._asset_semantically_equal(existing, merged):
                    action = "updated"
                    merged["updated_at"] = utc_now_iso()
                else:
                    merged = existing

                deduped_assets[idx] = merged
                outcomes.append({"action": action, "type": key[0], "value": key[1]})
                continue

            entry = dict(item)
            entry.setdefault("created_at", utc_now_iso())
            key_to_idx[key] = len(deduped_assets)
            deduped_assets.append(entry)
            outcomes.append({"action": "created", "type": key[0], "value": key[1]})

        data["assets"] = deduped_assets
        self._write(data)
        return {
            "outcomes": outcomes,
            "duplicate_collapsed": duplicate_collapsed,
            "total_assets": len(deduped_assets),
        }

    def list_assets(self) -> List[Dict[str, Any]]:
        data = self._read()
        return data["assets"]

    def register_asn_source(self, source: Dict[str, Any]) -> Dict[str, Any]:
        data = self._read()
        source = dict(source)
        source.setdefault("created_at", utc_now_iso())

        existing: Optional[Dict[str, Any]] = None
        for item in data["asn_sources"]:
            if item.get("name") == source.get("name"):
                existing = item
                break

        if existing is None:
            data["asn_sources"].append(source)
        else:
            existing.update(source)
            existing["updated_at"] = utc_now_iso()

        self._write(data)
        return source

    def get_asn_sources(self) -> List[Dict[str, Any]]:
        data = self._read()
        return data["asn_sources"]

    def get_asn_source(self, name: str) -> Optional[Dict[str, Any]]:
        data = self._read()
        for source in data["asn_sources"]:
            if source.get("name") == name:
                return source
        return None

    def save_assets(self, assets: List[Dict[str, Any]]) -> None:
        data = self._read()
        data["assets"] = assets
        self._write(data)

    def add_probe(self, probe: Dict[str, Any]) -> Dict[str, Any]:
        data = self._read()
        probe = dict(probe)
        probe.setdefault("created_at", utc_now_iso())
        data["probes"].append(probe)
        probe_id = len(data["probes"]) - 1

        target = probe.get("target") if isinstance(probe.get("target"), dict) else {}
        target_type = target.get("type")
        target_value = target.get("value")
        kind = probe.get("kind")
        checked_at = probe.get("checked_at")
        status = probe.get("status")

        if isinstance(target_type, str) and isinstance(target_value, str) and isinstance(kind, str):
            for asset in data["assets"]:
                if asset.get("type") == target_type and asset.get("value") == target_value:
                    latest = asset.setdefault("probe_latest", {})
                    latest[kind] = {
                        "status": status,
                        "checked_at": checked_at,
                        "probe_id": probe_id,
                    }

        self._write(data)
        return probe

    def list_probes(self) -> List[Dict[str, Any]]:
        data = self._read()
        return data["probes"]

    def add_batch_run(self, run: Dict[str, Any]) -> Dict[str, Any]:
        data = self._read()
        run = dict(run)
        run.setdefault("created_at", utc_now_iso())
        data["batch_runs"].append(run)
        self._write(data)
        return run

    def list_batch_runs(self) -> List[Dict[str, Any]]:
        data = self._read()
        return data["batch_runs"]

    def add_discovery(self, discovery: Dict[str, Any]) -> Dict[str, Any]:
        data = self._read()
        discovery = dict(discovery)
        discovery.setdefault("created_at", utc_now_iso())
        data["discoveries"].append(discovery)
        self._write(data)
        return discovery

    def list_discoveries(self) -> List[Dict[str, Any]]:
        data = self._read()
        return data["discoveries"]

    def add_reconciliation(self, reconciliation: Dict[str, Any]) -> Dict[str, Any]:
        data = self._read()
        entry = dict(reconciliation)
        entry.setdefault("created_at", utc_now_iso())
        data["reconciliations"].append(entry)
        self._write(data)
        return entry

    def list_reconciliations(self) -> List[Dict[str, Any]]:
        data = self._read()
        rows = data.get("reconciliations")
        if not isinstance(rows, list):
            return []
        return [dict(x) for x in rows if isinstance(x, dict)]

    def save_reconciliations(self, rows: List[Dict[str, Any]]) -> None:
        data = self._read()
        normalized: List[Dict[str, Any]] = []
        for item in rows:
            if isinstance(item, dict):
                normalized.append(_json_clone(item))
        data["reconciliations"] = normalized
        self._write(data)

    def add_reconciliation_feedback(self, feedback: Dict[str, Any]) -> Dict[str, Any]:
        data = self._read()
        entry = dict(feedback)
        entry.setdefault("created_at", utc_now_iso())
        data["reconciliation_feedbacks"].append(_json_clone(entry))
        self._write(data)
        return entry

    def list_reconciliation_feedbacks(self) -> List[Dict[str, Any]]:
        data = self._read()
        rows = data.get("reconciliation_feedbacks")
        if not isinstance(rows, list):
            return []
        return [dict(x) for x in rows if isinstance(x, dict)]

    def save_asset_relations(self, rows: List[Dict[str, Any]]) -> None:
        data = self._read()
        normalized: List[Dict[str, Any]] = []
        for item in rows:
            if isinstance(item, dict):
                normalized.append(_json_clone(item))
        data["asset_relations"] = normalized
        self._write(data)

    def list_asset_relations(self) -> List[Dict[str, Any]]:
        data = self._read()
        rows = data.get("asset_relations")
        if not isinstance(rows, list):
            return []
        return [dict(x) for x in rows if isinstance(x, dict)]

    def save_discovery_rules(self, rules: Dict[str, Any]) -> Dict[str, Any]:
        data = self._read()
        data["discovery_rules"] = dict(rules)
        self._write(data)
        return data["discovery_rules"]

    def load_discovery_rules(self) -> Dict[str, Any]:
        data = self._read()
        return dict(data.get("discovery_rules") or {})

    def list_discovery_rule_versions(self) -> List[Dict[str, Any]]:
        data = self._read()
        versions = data.get("discovery_rule_versions") or []
        normalized: List[Dict[str, Any]] = []
        for item in versions:
            if isinstance(item, dict):
                normalized.append(dict(item))
        return normalized

    def append_discovery_rule_version(
        self,
        rules: Dict[str, Any],
        *,
        action: str,
        meta: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        data = self._read()
        versions = data.get("discovery_rule_versions") or []
        last_num = 0
        if versions and isinstance(versions[-1], dict):
            try:
                last_num = int(versions[-1].get("version", 0))
            except (TypeError, ValueError):
                last_num = len(versions)

        version = last_num + 1
        entry: Dict[str, Any] = {
            "version": version,
            "version_id": f"v{version:04d}",
            "action": action,
            "created_at": utc_now_iso(),
            "rules": _json_clone(dict(rules)),
        }
        if isinstance(meta, dict) and meta:
            entry["meta"] = _json_clone(meta)

        versions.append(entry)
        data["discovery_rule_versions"] = versions
        data["discovery_rules"] = _json_clone(dict(rules))
        self._write(data)
        return entry

    def get_discovery_rule_version(self, version: int) -> Optional[Dict[str, Any]]:
        versions = self.list_discovery_rule_versions()
        for item in versions:
            try:
                if int(item.get("version", 0)) == int(version):
                    return item
            except (TypeError, ValueError):
                continue
        return None

    def add_import_job(self, job: Dict[str, Any]) -> Dict[str, Any]:
        data = self._read()
        entry = dict(job)
        entry.setdefault("created_at", utc_now_iso())
        data["import_jobs"].append(entry)
        self._write(data)
        return entry

    def list_import_jobs(self) -> List[Dict[str, Any]]:
        data = self._read()
        jobs = data.get("import_jobs")
        if not isinstance(jobs, list):
            return []
        normalized: List[Dict[str, Any]] = []
        for item in jobs:
            if isinstance(item, dict):
                normalized.append(dict(item))
        return normalized

    def register_passive_source(self, source: Dict[str, Any]) -> Dict[str, Any]:
        data = self._read()
        source = dict(source)
        source.setdefault("created_at", utc_now_iso())

        existing: Optional[Dict[str, Any]] = None
        for item in data["passive_sources"]:
            if item.get("name") == source.get("name"):
                existing = item
                break

        if existing is None:
            data["passive_sources"].append(source)
        else:
            existing.update(source)
            existing["updated_at"] = utc_now_iso()

        self._write(data)
        return source

    def get_passive_sources(self) -> List[Dict[str, Any]]:
        data = self._read()
        sources = data.get("passive_sources")
        if not isinstance(sources, list):
            return []
        normalized: List[Dict[str, Any]] = []
        for item in sources:
            if isinstance(item, dict):
                normalized.append(dict(item))
        return normalized

    def get_passive_source(self, name: str) -> Optional[Dict[str, Any]]:
        for source in self.get_passive_sources():
            if source.get("name") == name:
                return source
        return None

    def add_analysis(self, analysis: Dict[str, Any]) -> Dict[str, Any]:
        data = self._read()
        entry = dict(analysis)
        entry.setdefault("created_at", utc_now_iso())
        data["analyses"].append(_json_clone(entry))
        self._write(data)
        return entry

    def list_analyses(self) -> List[Dict[str, Any]]:
        data = self._read()
        rows = data.get("analyses")
        if not isinstance(rows, list):
            return []
        return [dict(x) for x in rows if isinstance(x, dict)]

    def find_asset(self, *, asset_type: str, value: str) -> Optional[Dict[str, Any]]:
        for item in self.list_assets():
            if item.get("type") == asset_type and item.get("value") == value:
                return item
        return None

    def _asset_identity(self, item: Dict[str, Any]) -> Optional[tuple]:
        asset_type = item.get("type")
        value = item.get("value")
        if not isinstance(asset_type, str) or not isinstance(value, str):
            return None
        asset_type = asset_type.strip().lower()
        value = value.strip()
        if not asset_type or not value:
            return None
        return (asset_type, value)

    def _asset_semantically_equal(self, old: Dict[str, Any], new: Dict[str, Any]) -> bool:
        volatile_fields = {"checked_at", "updated_at"}
        old_norm = {k: v for k, v in old.items() if k not in volatile_fields}
        new_norm = {k: v for k, v in new.items() if k not in volatile_fields}
        return old_norm == new_norm
