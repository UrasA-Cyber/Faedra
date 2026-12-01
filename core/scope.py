# Uras AKAS | urasakas.com
"""Fail-closed target scope policy for authorized assessments."""
from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit

import yaml


class ScopeError(ValueError):
    """Raised when a target or scope definition is invalid/out of scope."""


_HOST_RE = re.compile(r"[a-z0-9_]([a-z0-9._:-]*[a-z0-9_])?|[0-9a-f:.]+")


def _host_port(value: str) -> tuple[str, int | None]:
    raw = str(value).strip()
    if not raw:
        raise ScopeError("Empty target")
    has_scheme = "://" in raw
    parsed = urlsplit(raw if has_scheme else f"//{raw}")
    if has_scheme and parsed.scheme.lower() not in {"http", "https"}:
        raise ScopeError(f"Unsupported target URL scheme: {parsed.scheme}")
    if parsed.username is not None or parsed.password is not None:
        raise ScopeError("Credentials are not allowed in target URLs")
    host = (parsed.hostname or "").rstrip(".").lower()
    try:
        port = parsed.port
        if has_scheme and port is None:
            port = {"http": 80, "https": 443}.get(parsed.scheme.lower())
    except ValueError as exc:
        raise ScopeError(f"Invalid port in target: {value}") from exc
    if not host:
        raise ScopeError(f"Could not parse host from target: {value}")
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ScopeError(f"Invalid internationalized host: {value}") from exc
    # Reject option-looking or malformed hosts so a target can never be
    # interpreted as a command-line flag by external tools (nmap, naabu...).
    if host.startswith("-") or not _HOST_RE.fullmatch(host):
        raise ScopeError(f"Invalid host in target: {value!r}")
    return host, port


def _matches_domain(host: str, pattern: str) -> bool:
    pattern = pattern.strip().lower().rstrip(".")
    if pattern.startswith("*."):
        suffix = pattern[2:]
        return host != suffix and host.endswith("." + suffix)
    return host == pattern


class ScopePolicy:
    """Explicit allowlist + denylist. No implicit subdomain expansion."""

    def __init__(self, data: dict[str, Any], source: str = "inline"):
        self.name = str(data.get("name") or "Authorized scope")
        # Auth configuration for authenticated scanning
        auth_data = data.get("auth")
        if auth_data:
            if not isinstance(auth_data, dict):
                raise ScopeError("auth must be a JSON/YAML mapping")
            self.auth = auth_data
        else:
            self.auth = None
        raw_policy = data.get("policy") or {}
        if not isinstance(raw_policy, dict):
            raise ScopeError("policy must be a mapping")
        allowed_modules = raw_policy.get("allowed_modules", [])
        required_headers = raw_policy.get("required_headers", [])
        if not isinstance(allowed_modules, list) or any(not isinstance(x, str) or not x.strip() for x in allowed_modules):
            raise ScopeError("policy.allowed_modules must be a list of non-empty module names")
        if not isinstance(required_headers, list) or any(not isinstance(x, str) or not x.strip() for x in required_headers):
            raise ScopeError("policy.required_headers must be a list of non-empty header names")
        self.policy = {
            "allowed_modules": [x.strip() for x in allowed_modules],
            "required_headers": [x.strip() for x in required_headers],
            "safe_mode_only": bool(raw_policy.get("safe_mode_only", False)),
            "automated_testing_prohibited": bool(raw_policy.get("automated_testing_prohibited", False)),
        }
        allow = data.get("allow") or {}
        deny = data.get("deny") or {}
        self.domains = self._strings(allow.get("domains"))
        self.hosts = self._strings(allow.get("hosts"))
        self.ips = self._strings(allow.get("ips"))
        self.cidrs = self._strings(allow.get("cidrs"))
        self.urls = self._strings(allow.get("urls"))
        self.excluded_domains = self._strings(deny.get("domains"))
        self.excluded_hosts = self._strings(deny.get("hosts"))
        self.excluded_ips = self._strings(deny.get("ips"))
        self.excluded_cidrs = self._strings(deny.get("cidrs"))
        self._validate_host_entries(self.hosts + self.excluded_hosts)
        self._validate_domain_entries(self.domains + self.excluded_domains)
        raw_ports = allow.get("ports")
        self.ports: set[int] | None = None
        if raw_ports is not None:
            if not isinstance(raw_ports, list) or not raw_ports:
                raise ScopeError("allow.ports must be a non-empty YAML list of integer ports")
            if any(isinstance(port, bool) or not isinstance(port, int) for port in raw_ports):
                raise ScopeError("allow.ports entries must be integers")
            self.ports = set(raw_ports)
            if any(port < 1 or port > 65535 for port in self.ports):
                raise ScopeError("allow.ports must contain valid TCP/UDP ports (1-65535)")
        self.source = source
        if not any((self.domains, self.hosts, self.ips, self.cidrs, self.urls)):
            raise ScopeError("Scope allowlist is empty; define at least one allowed domain, host, IP, CIDR, or URL")
        self._validate_networks(self.cidrs + self.excluded_cidrs)
        self._validate_addresses(self.ips + self.excluded_ips)
        for url in self.urls:
            try:
                parsed = urlsplit(url)
                if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
                    raise ScopeError(f"Invalid allowed URL origin: {url}")
                if parsed.username is not None or parsed.password is not None:
                    raise ScopeError(f"Credentials are not allowed in allowed URL origins: {url}")
                if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
                    raise ScopeError(f"Allowed URLs must be origins without paths, queries, or fragments: {url}")
                _host_port(url)
            except ValueError as exc:
                raise ScopeError(f"Invalid allowed URL origin: {url}") from exc

    @staticmethod
    def _strings(value: Any) -> list[str]:
        if value is None:
            return []
        if not isinstance(value, list):
            raise ScopeError("Scope entries must be YAML lists")
        if any(not isinstance(item, str) for item in value):
            raise ScopeError("Scope entries must contain strings only")
        return [item.strip().lower() for item in value if item.strip()]

    @staticmethod
    def _validate_host_entries(values: Iterable[str]) -> None:
        for value in values:
            try:
                _, port = _host_port(value)
            except ScopeError as exc:
                raise ScopeError(f"Invalid host entry: {value}") from exc
            if port is not None or "://" in value or "/" in value:
                raise ScopeError(f"Host entries must be bare hosts without ports or paths: {value}")

    @staticmethod
    def _validate_domain_entries(values: Iterable[str]) -> None:
        for value in values:
            candidate = value[2:] if value.startswith("*.") else value
            if "*" in candidate:
                raise ScopeError(f"Invalid domain wildcard: {value}")
            try:
                host, port = _host_port(candidate)
                ipaddress.ip_address(host)
            except ValueError:
                # A syntactically valid DNS name is expected here.
                try:
                    host, port = _host_port(candidate)
                except ScopeError as exc:
                    raise ScopeError(f"Invalid domain entry: {value}") from exc
            except ScopeError as exc:
                raise ScopeError(f"Invalid domain entry: {value}") from exc
            if port is not None or "://" in candidate or "/" in candidate:
                raise ScopeError(f"Domain entries must be bare DNS names: {value}")
            if not host or host.startswith(".") or ".." in host:
                raise ScopeError(f"Invalid domain entry: {value}")

    @staticmethod
    def _validate_networks(values: Iterable[str]) -> None:
        for value in values:
            try:
                ipaddress.ip_network(value, strict=False)
            except ValueError as exc:
                raise ScopeError(f"Invalid CIDR: {value}") from exc

    @staticmethod
    def _validate_addresses(values: Iterable[str]) -> None:
        for value in values:
            try:
                ipaddress.ip_address(value)
            except ValueError as exc:
                raise ScopeError(f"Invalid IP address: {value}") from exc

    @classmethod
    def from_file(cls, path: str | Path) -> "ScopePolicy":
        scope_path = Path(path)
        if not scope_path.is_file():
            raise ScopeError(f"Scope file not found: {scope_path}")
        try:
            data = yaml.safe_load(scope_path.read_text(encoding="utf-8")) or {}
        except Exception as exc:
            raise ScopeError(f"Could not parse scope file: {exc}") from exc
        return cls(data, source=str(scope_path))

    @classmethod
    def for_target(cls, target: str) -> "ScopePolicy":
        """Safe default: exact target host only, never all discovered subdomains."""
        host, port = _host_port(target)
        try:
            ipaddress.ip_address(host)
            data: dict[str, Any] = {"name": "Single target (default)", "allow": {"ips": [host]}}
        except ValueError:
            data = {"name": "Single target (default)", "allow": {"hosts": [host]}}
        if port:
            data["allow"]["ports"] = [port]
        return cls(data, source="default-target-only")

    def allows(self, value: str, *, check_port: bool = True) -> bool:
        try:
            host, port = _host_port(value)
        except ScopeError:
            return False

        if check_port and port is not None and self.ports is not None and port not in self.ports:
            return False

        # Deny rules always win.
        if host in self.excluded_hosts or host in self.excluded_ips:
            return False
        if any(_matches_domain(host, item) for item in self.excluded_domains):
            return False
        try:
            ip = ipaddress.ip_address(host)
            if any(ip in ipaddress.ip_network(net, strict=False) for net in self.excluded_cidrs):
                return False
            if host in self.ips or any(ip in ipaddress.ip_network(net, strict=False) for net in self.cidrs):
                return True
            return False
        except ValueError:
            pass

        if host in self.hosts:
            return True
        if any(_matches_domain(host, item) for item in self.domains):
            return True
        for item in self.urls:
            try:
                allowed_host, allowed_port = _host_port(item)
            except ScopeError:
                continue
            if host == allowed_host and (allowed_port is None or port == allowed_port):
                return True
        return False

    def filter(self, values: Iterable[str]) -> list[str]:
        return [value for value in values if self.allows(value)]

    def assert_target(self, target: str) -> None:
        if not self.allows(target):
            raise ScopeError(f"Target '{target}' is outside scope '{self.name}'")

    def summary(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "source": self.source,
            "allowed_domains": self.domains,
            "allowed_hosts": self.hosts,
            "allowed_ips": self.ips,
            "allowed_cidrs": self.cidrs,
            "allowed_urls": self.urls,
            "excluded_domains": self.excluded_domains,
            "excluded_hosts": self.excluded_hosts,
            "excluded_ips": self.excluded_ips,
            "excluded_cidrs": self.excluded_cidrs,
            "allowed_ports": sorted(self.ports) if self.ports is not None else None,
            "policy": self.policy,
        }

    @classmethod
    def from_hackerone_url(cls, url: str) -> "ScopePolicy":
        """HackerOne URL'sinden dinamik ScopePolicy oluşturur (YAML parser bozulmaz)."""
        from core.hackerone_scope import HackerOneScopeFetcher

        h1 = HackerOneScopeFetcher().from_url(url)

        allow_domains: list[str] = []
        allow_urls: list[str] = []
        deny_domains: list[str] = []
        deny_hosts: list[str] = []

        for asset in h1.in_scope:
            ident = asset.identifier.strip().lower()
            if asset.asset_type in {"url", "website"}:
                allow_urls.append(ident)
            elif asset.asset_type in {"domain", "subdomain", "wildcard"}:
                allow_domains.append(ident)
            else:
                # IP, ASN, etc. — treat conservatively as host/domain string
                allow_domains.append(ident)

        for ident in h1.out_of_scope:
            ident = ident.strip().lower()
            if ident.startswith("*."):
                deny_domains.append(ident)
            else:
                deny_hosts.append(ident)

        data = {
            "name": h1.name or h1.handle,
            "policy": {
                "allowed_modules": [],
                "required_headers": [],
                "safe_mode_only": False,
                "automated_testing_prohibited": False,
            },
            "allow": {
                "domains": allow_domains,
                "urls": allow_urls,
            },
            "deny": {
                "domains": deny_domains,
                "hosts": deny_hosts,
            },
        }
        return cls(data, source=f"hackerone:{h1.handle}")
