"""Read-only Active Directory inventory over verified LDAPS.

No password spraying, password changes, group modifications, or remote command
execution. Use a dedicated least-privilege directory account.
"""
from __future__ import annotations
import os
from urllib.parse import urlsplit
from typing import Any

class DirectoryConnectorError(RuntimeError): pass

PRIVILEGED_GROUP_MARKERS = (
    "domain admins", "enterprise admins", "schema admins", "administrators",
    "account operators", "backup operators", "server operators", "print operators",
)

def analyze_active_directory_snapshot(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Identify high-value AD configuration observations from a read-only inventory.

    Results are triage signals, not proof of compromise or effective access.
    """
    findings: list[dict[str, Any]] = []
    for row in entries[:5000]:
        if not isinstance(row, dict):
            continue
        account = str(row.get("sam_account_name") or row.get("display_name") or "unknown")[:256]
        try:
            uac = int(row.get("user_account_control") or 0)
        except (TypeError, ValueError):
            uac = 0
        groups = [str(x).lower() for x in (row.get("member_of") or [])]
        if row.get("enabled") and uac & 0x80000:
            findings.append({"id": "AD-UNCONSTRAINED-DELEGATION", "asset": account,
                             "severity": "high", "confidence": "configuration_observation",
                             "message": "Enabled account is marked for unconstrained delegation; review whether delegation is required."})
        if row.get("enabled") and uac & 0x10000:
            findings.append({"id": "AD-PASSWORD-NEVER-EXPIRES", "asset": account,
                             "severity": "medium", "confidence": "configuration_observation",
                             "message": "Enabled account has DONT_EXPIRE_PASSWORD set; verify the account type and compensating controls."})
        if row.get("enabled") and row.get("admin_count") in (1, "1", True):
            findings.append({"id": "AD-PROTECTED-ACCOUNT-MARKER", "asset": account,
                             "severity": "medium", "confidence": "configuration_observation",
                             "message": "adminCount is set; verify current privileged-group membership and ACL inheritance."})
        if row.get("enabled") and row.get("service_principal_names"):
            findings.append({"id": "AD-SERVICE-PRINCIPAL-NAME", "asset": account,
                             "severity": "medium", "confidence": "configuration_observation",
                             "message": "Enabled account has one or more SPNs; review service-account privilege and managed-password controls."})
        privileged = [marker for marker in PRIVILEGED_GROUP_MARKERS if any(marker in group for group in groups)]
        if row.get("enabled") and privileged:
            findings.append({"id": "AD-PRIVILEGED-GROUP-MEMBERSHIP", "asset": account,
                             "severity": "high", "confidence": "directory_membership_observation",
                             "groups": privileged,
                             "message": "Account is directly listed in a privileged group; validate business need and nested membership."})
    findings.sort(key=lambda x: (x["severity"] != "high", x["id"], x["asset"]))
    return {"engine": "Faedra Active Directory Posture Analysis", "status": "completed",
            "account_count": min(len(entries), 5000), "finding_count": len(findings), "findings": findings,
            "limitations": ["Analysis uses returned user attributes and direct memberOf values only.",
                            "Nested groups, effective ACLs, AD CS templates, trusts and GPOs are not evaluated.",
                            "Findings are configuration observations and require directory-owner validation."]}

def inventory_active_directory(*, server_uri: str | None = None, bind_user: str | None = None,
                                bind_password: str | None = None, search_base: str | None = None,
                                max_entries: int = 1000, connection_factory: Any = None) -> dict[str, Any]:
    server_uri = server_uri or os.getenv("FAEDRA_AD_LDAPS_URI", "")
    bind_user = bind_user or os.getenv("FAEDRA_AD_BIND_USER", "")
    bind_password = bind_password or os.getenv("FAEDRA_AD_BIND_PASSWORD", "")
    search_base = search_base or os.getenv("FAEDRA_AD_SEARCH_BASE", "")
    if not all((server_uri, bind_user, bind_password, search_base)):
        return {"provider": "active_directory", "status": "not_configured", "read_only": True,
                "required": ["FAEDRA_AD_LDAPS_URI", "FAEDRA_AD_BIND_USER",
                             "FAEDRA_AD_BIND_PASSWORD", "FAEDRA_AD_SEARCH_BASE"]}
    if not server_uri.lower().startswith("ldaps://"):
        raise ValueError("Active Directory connector requires LDAPS; plaintext LDAP is not supported")
    limit = min(max(int(max_entries), 1), 5000)
    conn = None
    try:
        if connection_factory is None:
            import ldap3
            parsed = urlsplit(server_uri)
            if not parsed.hostname or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
                raise ValueError("FAEDRA_AD_LDAPS_URI must be an LDAPS host URL without a path")
            tls = ldap3.Tls(validate=2)
            server = ldap3.Server(parsed.hostname, port=parsed.port or 636,
                                  use_ssl=True, tls=tls, get_info=ldap3.NONE)
            conn = ldap3.Connection(server, user=bind_user, password=bind_password,
                                    auto_bind=True, read_only=True, receive_timeout=15)
        else:
            conn = connection_factory(server_uri, bind_user, bind_password)
        ok = conn.search(search_base, "(&(objectCategory=person)(objectClass=user))",
                         attributes=["sAMAccountName", "displayName", "userAccountControl",
                                     "memberOf", "whenCreated", "lastLogonTimestamp", "adminCount",
                                     "servicePrincipalName"],
                         size_limit=limit)
        if not ok and getattr(conn, "result", {}).get("result", 0) not in (0, 4):
            raise DirectoryConnectorError("LDAP search failed; inspect local directory logs")
        rows = []
        raw_entries = list(getattr(conn, "entries", []))
        for entry in raw_entries[:limit]:
            def attr(name):
                value = getattr(entry, name, None)
                return value.value if value is not None else None
            uac = attr("userAccountControl")
            try:
                uac_int = int(uac or 0)
            except (TypeError, ValueError):
                uac_int = 0
            member_of = attr("memberOf") or []
            spns = attr("servicePrincipalName") or []
            rows.append({"sam_account_name": attr("sAMAccountName"), "display_name": attr("displayName"),
                         "user_account_control": uac_int, "enabled": not bool(uac_int & 2),
                         "admin_count": attr("adminCount"),
                         "service_principal_names": list(spns) if isinstance(spns, (list, tuple, set)) else [str(spns)] if spns else [],
                         "member_of": list(member_of) if isinstance(member_of, (list, tuple, set)) else [str(member_of)] if member_of else [],
                         "created": str(attr("whenCreated") or ""),
                         "last_logon_timestamp": str(attr("lastLogonTimestamp") or "")})
        analysis = analyze_active_directory_snapshot(rows)
        return {"provider": "active_directory", "status": "connected", "read_only": True,
                "entries": rows, "count": len(rows), "truncated": len(raw_entries) > limit,
                "analysis": analysis,
                "limitations": ["Directory attributes are inventory observations, not proof of effective permissions.",
                                "Nested group membership, effective ACLs, AD CS templates, trusts and GPOs are not evaluated."]}
    except ImportError as exc:
        raise DirectoryConnectorError("Install ldap3 to enable Active Directory inventory") from exc
    except Exception as exc:
        if isinstance(exc, (ValueError, DirectoryConnectorError)): raise
        raise DirectoryConnectorError("Active Directory connection failed; credentials were not logged") from exc
    finally:
        if conn is not None:
            try:
                conn.unbind()
            except Exception:
                pass
