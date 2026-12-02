# Uras AKAS | urasakas.com
"""
Faedra Pro - Notification & Integration Hub
Author: Uras AKAS | urasakas.com

Sends medium+ findings to Discord, Telegram and/or Slack when configured.
Never runs if notifications are disabled in config.
"""

from __future__ import annotations
import re
from typing import List, Optional

import httpx

from core.plugin_base import BaseModule
from core.models import ModuleResult, Finding, Severity


def _redact(text: object, *secrets: str) -> str:
    """Remove webhook URLs / bot tokens from error strings before logging them."""
    out = str(text)
    for secret in secrets:
        if secret:
            out = out.replace(secret, "***")
    return re.sub(r"(https?://[^\s'\"]*?)(/bot[0-9]+:[A-Za-z0-9_-]+)", r"\1/bot***", out)


class NotificationModule(BaseModule):
    name = "notification"
    description = "Notification hub (Discord / Telegram / Slack)"
    version = "1.3.0"
    categories = ["support"]
    is_active = False

    def self_test(self) -> dict:
        from types import SimpleNamespace
        try:
            secret = "https://discord.example/webhook/secret-token"
            redacted = _redact(f"request failed: {secret}", secret)
            assert secret not in redacted
            assert "***" in redacted

            finding = SimpleNamespace(
                severity=Severity.HIGH,
                title="Missing security header",
                description="Content-Security-Policy is missing",
                asset="example.invalid",
            )

            summary = self._build_text_summary("example.invalid", [finding])
            assert "Important findings: 1" in summary
            assert "[HIGH] Missing security header" in summary

            embed = self._build_discord_embed("example.invalid", [finding])
            assert len(embed["embeds"]) == 1
            assert len(embed["embeds"][0]["fields"]) == 1
            assert embed["embeds"][0]["fields"][0]["name"].startswith("[HIGH]")

            return {"status": "pass", "reason": "Secret redaction and notification formatting checks passed"}
        except Exception as exc:
            return {"status": "fail", "reason": f"{type(exc).__name__}: {exc}"}

    async def run(self, target: str, context: Optional[dict] = None) -> ModuleResult:
        result = self.create_result(target)
        context = context or {}
        findings: List[Finding] = list(context.get("findings", []))

        if not self.config.notification.enabled:
            self.log("Notifications disabled in config", "debug")
            result.stats = {"notifications_sent": 0, "enabled": False}
            return result

        important = [
            f for f in findings
            if f.severity in (Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)
        ]
        if not important:
            self.log("No medium+ findings to notify")
            result.stats = {"notifications_sent": 0, "important_findings": 0}
            return result

        text_summary = self._build_text_summary(target, important)
        embed_payload = self._build_discord_embed(target, important)
        sent = 0
        channels: List[str] = []

        if self.config.notification.discord_webhook:
            if await self._send_discord(text_summary, embed_payload):
                sent += 1
                channels.append("discord")

        if (
            self.config.notification.telegram_bot_token
            and self.config.notification.telegram_chat_id
        ):
            if await self._send_telegram(text_summary):
                sent += 1
                channels.append("telegram")

        if self.config.notification.slack_webhook:
            if await self._send_slack(text_summary):
                sent += 1
                channels.append("slack")

        if not channels:
            self.log("No notification channels configured", "warning")

        result.stats = {
            "notifications_sent": sent,
            "important_findings": len(important),
            "channels": channels,
        }
        result.raw["summary_preview"] = text_summary[:500]
        self.log(f"Sent {sent} notification(s) via {channels or 'none'}", "success")
        return result

    def _build_text_summary(self, target: str, findings: List[Finding]) -> str:
        crit = sum(1 for f in findings if f.severity == Severity.CRITICAL)
        high = sum(1 for f in findings if f.severity == Severity.HIGH)
        med = sum(1 for f in findings if f.severity == Severity.MEDIUM)

        lines = [
            f"Faedra Pro Alert — {target}",
            f"Important findings: {len(findings)} "
            f"(critical={crit}, high={high}, medium={med})",
            "",
        ]
        # Highest severity first
        ordered = sorted(
            findings,
            key=lambda f: {"critical": 0, "high": 1, "medium": 2}.get(f.severity.value, 9),
        )
        for f in ordered[:10]:
            lines.append(f"• [{f.severity.value.upper()}] {f.title}")
        if len(findings) > 10:
            lines.append(f"... and {len(findings) - 10} more")
        return "\n".join(lines)

    def _build_discord_embed(self, target: str, findings: List[Finding]) -> dict:
        color = 0xE74C3C  # red-ish for high impact
        if all(f.severity == Severity.MEDIUM for f in findings):
            color = 0xF39C12
        fields = []
        for f in findings[:6]:
            fields.append({
                "name": f"[{f.severity.value.upper()}] {f.title[:80]}",
                "value": (f.description or f.asset or "-")[:200],
                "inline": False,
            })
        return {
            "embeds": [{
                "title": f"Faedra Alert — {target}",
                "description": f"{len(findings)} medium+ finding(s)",
                "color": color,
                "fields": fields,
                "footer": {"text": "Faedra Pro · Uras AKAS | urasakas.com"},
            }]
        }

    async def _send_discord(self, content: str, embed_payload: dict) -> bool:
        url = self.config.notification.discord_webhook
        try:
            async with httpx.AsyncClient(timeout=12.0) as client:
                # Prefer rich embed; fall back to plain content
                resp = await client.post(url, json=embed_payload)
                if resp.status_code in (200, 204):
                    return True
                resp = await client.post(url, json={"content": content[:1900]})
                return resp.status_code in (200, 204)
        except Exception as e:
            self.log(f"Discord notification failed: {_redact(e, url)}", "warning")
            return False

    async def _send_telegram(self, content: str) -> bool:
        token = self.config.notification.telegram_bot_token
        chat_id = self.config.notification.telegram_chat_id
        url = f"https://api.telegram.org/bot{token}/sendMessage"
        try:
            async with httpx.AsyncClient(timeout=12.0) as client:
                resp = await client.post(url, json={
                    "chat_id": chat_id,
                    "text": content[:4000],
                    "disable_web_page_preview": True,
                })
                return resp.status_code == 200
        except Exception as e:
            self.log(f"Telegram notification failed: {_redact(e, token, url)}", "warning")
            return False

    async def _send_slack(self, content: str) -> bool:
        url = self.config.notification.slack_webhook
        try:
            async with httpx.AsyncClient(timeout=12.0) as client:
                resp = await client.post(url, json={"text": content[:3000]})
                return resp.status_code in (200, 204)
        except Exception as e:
            self.log(f"Slack notification failed: {_redact(e, url)}", "warning")
            return False
