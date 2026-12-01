# Uras AKAS | urasakas.com
"""Faedra Pro - Multi-Program Continuous Monitoring.
Track multiple programs, detect new assets/subdomains, notify on changes.
Author: Uras AKAS | urasakas.com
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Set


@dataclass
class ProgramState:
    program_handle: str
    platform: str = "hackerone"
    last_check: str = ""
    assets: Set[str] = field(default_factory=set)
    subdomains: Set[str] = field(default_factory=set)


@dataclass
class MonitorDiff:
    program: str
    new_assets: List[str] = field(default_factory=list)
    new_subdomains: List[str] = field(default_factory=list)
    removed_assets: List[str] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class ProgramMonitor:
    def __init__(self, state_dir: str = "data/monitor"):
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)

    def _state_path(self, handle: str) -> Path:
        return self.state_dir / f"{handle.replace('/', '_')}.json"

    def load_state(self, handle: str) -> ProgramState:
        p = self._state_path(handle)
        if not p.exists():
            return ProgramState(program_handle=handle)
        data = json.loads(p.read_text())
        return ProgramState(
            program_handle=data["program_handle"],
            platform=data.get("platform", "hackerone"),
            last_check=data.get("last_check", ""),
            assets=set(data.get("assets", [])),
            subdomains=set(data.get("subdomains", [])),
        )

    def save_state(self, state: ProgramState):
        p = self._state_path(state.program_handle)
        p.write_text(json.dumps({
            "program_handle": state.program_handle,
            "platform": state.platform,
            "last_check": datetime.now(timezone.utc).isoformat(),
            "assets": sorted(state.assets),
            "subdomains": sorted(state.subdomains),
        }, indent=2))

    def diff(self, handle: str, current_assets: Set[str],
             current_subdomains: Set[str]) -> MonitorDiff:
        old = self.load_state(handle)
        d = MonitorDiff(program=handle)
        d.new_assets = sorted(current_assets - old.assets)
        d.new_subdomains = sorted(current_subdomains - old.subdomains)
        d.removed_assets = sorted(old.assets - current_assets)
        return d

    def update(self, handle: str, assets: Set[str], subdomains: Set[str]):
        state = self.load_state(handle)
        state.assets = assets
        state.subdomains = subdomains
        self.save_state(state)