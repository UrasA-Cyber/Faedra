# Uras AKAS | urasakas.com
"""
Faedra Pro - Asset Inventory & Continuous Monitoring Module
Author: Uras AKAS | urasakas.com

Maintains a persistent inventory of discovered assets and supports
change detection (new / updated / disappeared) between runs.
"""

from __future__ import annotations
import json
import ipaddress
from pathlib import Path
from typing import Dict, List, Optional

from core.plugin_base import BaseModule
from core.models import ModuleResult, Asset, Finding, AssetType, Severity, utc_now


class AssetInventoryModule(BaseModule):
    name = "asset_inventory"
    description = "Asset Inventory & Continuous Monitoring with change detection"
    version = "1.3.0"
    categories = ["inventory", "monitoring"]
    is_active = False

    def __init__(self, config):
        super().__init__(config)
        self.inventory_dir = Path(config.paths.assets_dir)
        self.inventory_dir.mkdir(parents=True, exist_ok=True)

    def self_test(self) -> dict:
        import tempfile
        try:
            assert self._looks_like_ip("192.0.2.10")
            assert self._looks_like_ip("2001:db8::1")
            assert not self._looks_like_ip("example.com")
            assert not self._looks_like_ip("999.999.999.999")

            assert "/" not in self._safe_name("../../etc/passwd")
            assert len(self._safe_name("a" * 120)) <= 80

            with tempfile.TemporaryDirectory(prefix="faedra-inventory-test-") as directory:
                path = Path(directory) / "inventory.json"
                payload = {"target": "example.invalid", "run_count": 1, "assets": []}
                self._save_inventory(path, payload)
                loaded = self._load_inventory(path)
                assert loaded == payload

                broken = Path(directory) / "broken.json"
                broken.write_text("{invalid json", encoding="utf-8")
                assert self._load_inventory(broken) == {"assets": []}

            return {"status": "pass", "reason": "IP validation, safe naming and inventory persistence checks passed"}
        except Exception as exc:
            return {"status": "fail", "reason": f"{type(exc).__name__}: {exc}"}

    async def run(self, target: str, context: Optional[dict] = None) -> ModuleResult:
        result = self.create_result(target)
        context = context or {}
        incoming_assets: List[Asset] = list(context.get("assets", []))

        # Always track the root target itself
        if not any(a.value == target for a in incoming_assets):
            incoming_assets.append(Asset(
                value=target,
                type=AssetType.DOMAIN if not self._looks_like_ip(target) else AssetType.IP,
                source=self.name,
                parent=None,
            ))

        self.log(f"Updating asset inventory for {target} ({len(incoming_assets)} incoming)")

        inventory_file = self.inventory_dir / f"{self._safe_name(target)}.json"
        previous = self._load_inventory(inventory_file)
        prev_map: Dict[str, dict] = {a["value"]: a for a in previous.get("assets", [])}

        current_map: Dict[str, dict] = dict(prev_map)
        new_assets: List[Asset] = []
        updated_assets: List[Asset] = []
        tech_changes: List[str] = []
        port_changes: List[str] = []

        now = utc_now().isoformat()

        for asset in incoming_assets:
            key = asset.value
            if key not in current_map:
                entry = asset.model_dump(mode="json")
                entry["first_seen"] = now
                entry["last_seen"] = now
                current_map[key] = entry
                new_assets.append(asset)
            else:
                old = current_map[key]
                old["last_seen"] = now
                # Merge technologies
                if asset.technologies:
                    existing_tech = set(old.get("technologies") or [])
                    added = set(asset.technologies) - existing_tech
                    if added:
                        tech_changes.append(f"{key}: +{', '.join(sorted(added))}")
                    existing_tech.update(asset.technologies)
                    old["technologies"] = sorted(existing_tech)
                # Merge ports
                if asset.ports:
                    existing_ports = set(old.get("ports") or [])
                    added_ports = set(asset.ports) - existing_ports
                    if added_ports:
                        port_changes.append(f"{key}: +{', '.join(map(str, sorted(added_ports)))}")
                    existing_ports.update(asset.ports)
                    old["ports"] = sorted(existing_ports)
                if asset.alive is not None:
                    old["alive"] = asset.alive
                if asset.headers:
                    old["headers"] = {**(old.get("headers") or {}), **asset.headers}
                if asset.metadata:
                    old["metadata"] = {**(old.get("metadata") or {}), **asset.metadata}
                current_map[key] = old
                updated_assets.append(asset)

        # Disappeared: previously seen under this parent, not in this run's incoming set
        current_values = {a.value for a in incoming_assets}
        disappeared: List[str] = []
        for val, data in list(current_map.items()):
            parent = data.get("parent")
            if val not in current_values and (parent == target or val == target):
                # Keep in inventory but flag
                disappeared.append(val)

        inventory = {
            "target": target,
            "updated_at": now,
            "run_count": int(previous.get("run_count") or 0) + 1,
            "assets": list(current_map.values()),
        }
        self._save_inventory(inventory_file, inventory)

        # Inventory deltas are observations, not vulnerabilities. Keeping them out
        # of Finding prevents first-run asset discovery from inflating bug counts.
        observations = []
        if new_assets:
            observations.append({
                "type": "new_assets", "severity": "info",
                "count": len(new_assets), "assets": [a.value for a in new_assets],
                "message": "Newly inventoried assets; not a security finding.",
            })
        if disappeared:
            observations.append({
                "type": "assets_not_observed", "severity": "info",
                "count": len(disappeared), "assets": disappeared,
                "message": "Previously inventoried assets were not observed this run; verify before treating as removed.",
            })
        if tech_changes:
            observations.append({
                "type": "technology_change", "severity": "info",
                "changes": tech_changes,
                "message": "Technology fingerprint changes; not proof of a vulnerability.",
            })
        if port_changes:
            observations.append({
                "type": "port_change", "severity": "info",
                "changes": port_changes,
                "message": "Port inventory changes; exposure alone is not a vulnerability.",
            })
        result.raw["observations"] = observations

        # Re-export for downstream
        for data in current_map.values():
            try:
                fields = {k: v for k, v in data.items() if k in Asset.model_fields}
                self.add_asset(result, Asset(**fields))
            except Exception:
                continue

        result.stats = {
            "total_tracked": len(current_map),
            "new": len(new_assets),
            "updated": len(updated_assets),
            "disappeared": len(disappeared),
            "tech_changes": len(tech_changes),
            "port_changes": len(port_changes),
            "run_count": inventory["run_count"],
        }
        result.raw["inventory_file"] = str(inventory_file)
        self.log(
            f"Inventory updated — total={len(current_map)} new={len(new_assets)} "
            f"disappeared={len(disappeared)} runs={inventory['run_count']}",
            "success",
        )
        return result

    def _safe_name(self, target: str) -> str:
        return "".join(c if c.isalnum() or c in "-_." else "_" for c in target)[:80]

    def _looks_like_ip(self, value: str) -> bool:
        try:
            ipaddress.ip_address(value)
            return True
        except ValueError:
            return False

    def _load_inventory(self, path: Path) -> dict:
        if path.exists():
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                return {"assets": []}
        return {"assets": []}

    def _save_inventory(self, path: Path, data: dict):
        path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
