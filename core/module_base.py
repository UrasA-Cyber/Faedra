# Uras AKAS | urasakas.com
# core/module_base.py
from abc import ABC, abstractmethod
from typing import List, Optional
from core.command_tracker import CommandTracker
from core.config import FaedraConfig
from core.models import ModuleResult, Asset, Finding


class BaseModule(ABC):
    """
    Backward-compatible module base.
    Legacy modules calling BaseModule(config) still work.
    Orchestrator calls BaseModule(config, tracker, scope) — also works.
    safe_mode property removed; always returns False. Scope guard handles protection.
    """

    name: str = "base"
    description: str = "Base module"
    version: str = "1.0.0"
    author: str = "Uras AKAS | urasakas.com"

    categories: List[str] = []
    is_active: bool = False
    requires_privileged: bool = False

    def __init__(self, config: FaedraConfig, command_tracker: Optional[CommandTracker] = None,
                 scope=None):
        self.config = config
        self.command_tracker = command_tracker
        self.scope = scope
        self.findings: List = []

    @property
    def safe_mode(self) -> bool:
        """Return the active application safety policy for legacy modules."""
        return bool(getattr(getattr(self.config, "app", None), "safe_mode", True))

    @safe_mode.setter
    def safe_mode(self, value):
        app_config = getattr(self.config, "app", None)
        if app_config is not None:
            app_config.safe_mode = bool(value)

    @abstractmethod
    async def run(self, target: str, context: Optional[dict] = None):
        ...

    def self_test(self) -> dict:
        """Safe local module probe; subclasses should override with a synthetic, no-network test."""
        return {"status": "unverified", "reason": "module has no isolated self_test implementation"}

    def is_in_scope(self, value: str) -> bool:
        policy = getattr(self, "scope_policy", None)
        return policy is None or policy.allows(value)

    def filter_in_scope(self, values):
        return [value for value in values if self.is_in_scope(value)]

    def create_result(self, target: str) -> ModuleResult:
        return ModuleResult(module_name=self.name, target=target)

    def add_asset(self, result: ModuleResult, asset: Asset):
        result.assets.append(asset)

    def add_finding(self, result: ModuleResult, finding: Finding):
        result.findings.append(finding)

    def log(self, msg: str, level: str = "info"):
        prefix = {
            "info": "[*]",
            "success": "[✓]",
            "warning": "[!]",
            "error": "[✗]",
            "debug": "[.]",
        }.get(level, "[*]")
        print(f"{prefix} [{self.name}] {msg}")

    def _auth_headers(self) -> dict:
        """Build auth headers from scope config or environment."""
        auth = getattr(self.scope, "auth", None) if self.scope else None
        if not auth:
            return {}
        kind = auth.get("type", "").lower()
        if kind == "bearer":
            token = auth.get("token") or __import__("os").environ.get("FAEDRA_AUTH_TOKEN", "")
            return {"Authorization": f"Bearer {token}"} if token else {}
        if kind == "basic":
            import base64
            user = auth.get("username", "")
            pwd = auth.get("password") or __import__("os").environ.get("FAEDRA_AUTH_PASSWORD", "")
            raw = f"{user}:{pwd}".encode()
            return {"Authorization": f"Basic {base64.b64encode(raw).decode()}"}
        return {}

    def _auth_cookies(self) -> dict:
        auth = getattr(self.scope, "auth", None) if self.scope else None
        if not auth or auth.get("type", "").lower() != "cookie":
            return {}
        cookies = {}
        for c in auth.get("cookies", []):
            if "=" in c:
                k, v = c.split("=", 1)
                cookies[k.strip()] = v.strip()
        return cookies

    def http_client(self, timeout: float = 10.0):
        """Scope-enforcing, rate-limited, audited HTTP client for target requests."""
        from pathlib import Path
        from utils.http import make_scoped_client
        headers = {
            "User-Agent": getattr(self.config.scan, "user_agent", "Faedra/5.1"),
            **self._auth_headers(),
        }
        cookies = self._auth_cookies() or None
        return make_scoped_client(
            self.config, getattr(self, "scope_policy", None), timeout=timeout,
            headers=headers, cookies=cookies,
        )


class TrackedModule(BaseModule, ABC):
    """Komut çalıştıran, kaydeden ve açıklayan modül tabanı."""

    name: str = "base"
    description: str = ""
    command_examples: list = []   # örnek komutlar, öğretim için

    def __init__(self, config, command_tracker: Optional[CommandTracker] = None,
                 scope=None):
        super().__init__(config, command_tracker=command_tracker, scope=scope)
        self.tracker = command_tracker
        self.scope = scope
        self.findings: List = []

    @abstractmethod
    async def run(self, target: str, context: Optional[dict] = None) -> None: ...

    def explain(self) -> str:
        """Kullanıcıya modülün ne yapacağını, hangi komutları çalıştıracağını anlatır."""
        lines = [f"▸ {self.name} — {self.description}"]
        if self.command_examples:
            lines.append("  Çalıştırılacak komut örnekleri:")
            for ex in self.command_examples:
                lines.append(f"    • {ex}")
        return "\n".join(lines)

    def _run_tool(self, cmd, description, target, timeout=None):
        """Modül içinden komut çağırma — tracker otomatik kaydeder."""
        if self.command_tracker is None:
            raise RuntimeError(
                f"{self.__class__.__name__} komut çalıştırmak için "
                f"command_tracker gerektirir. Orchestrator üzerinden çalıştırın."
            )
        return self.command_tracker.execute(
            cmd, description, target,
            timeout=timeout or self.config.scan.timeout_seconds,
        )

    def _register_finding(self, finding, cmd_record):
        """Bulgu → komut bağlantısını kurar."""
        self.findings.append(finding)
        self.tracker.link_finding(cmd_record, finding.get("id", finding["title"]))