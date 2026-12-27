"""Actionable remediation snippets and optional webhook alert dispatchers (Slack, Discord, Telegram)."""

from __future__ import annotations

import ipaddress
import urllib.parse
from typing import Any

import httpx


def _is_valid_ip(raw_ip: str) -> bool:
    try:
        ipaddress.ip_address(raw_ip.strip())
        return True
    except ValueError:
        return False


def build_remediation(src_ip: str, alert_type: str = "") -> dict[str, Any]:
    """Generate safe, copyable defensive firewall commands and OSINT lookup links."""
    ip = (src_ip or "").strip()
    valid = _is_valid_ip(ip)
    if not valid:
        return {
            "ip": ip,
            "is_single_ip": False,
            "commands": {
                "linux_ufw": "# Distributed/aggregate alert — review individual source IPs in Alerts & Triage",
                "linux_iptables": "# Use upstream rate-limiting / SYN cookies: sudo sysctl -w net.ipv4.tcp_syncookies=1",
                "windows_netsh": "# Review individual source IPs before creating firewall blocks",
            },
            "links": {},
        }
    return {
        "ip": ip,
        "is_single_ip": True,
        "commands": {
            "linux_ufw": f"sudo ufw deny from {ip} to any",
            "linux_iptables": f"sudo iptables -A INPUT -s {ip} -j DROP",
            "windows_netsh": f'netsh advfirewall firewall add rule name="NetSentinel Block {ip}" dir=in action=block remoteip={ip}',
        },
        "links": {
            "abuseipdb": f"https://www.abuseipdb.com/check/{urllib.parse.quote(ip)}",
            "whois": f"https://who.is/whois-ip/ip-address/{urllib.parse.quote(ip)}",
            "shodan": f"https://www.shodan.io/host/{urllib.parse.quote(ip)}",
        },
        "advice": f"Verify whether {ip} belongs to a trusted host before applying permanent firewall rules ({alert_type}).",
    }


async def dispatch_webhook(webhook_url: str, alert_data: dict[str, Any], kind: str = "generic") -> dict[str, Any]:
    """Dispatch a High/Critical alert to Slack, Discord, or a generic webhook endpoint."""
    url = (webhook_url or "").strip()
    if not url.startswith(("https://", "http://")):
        raise ValueError("Webhook URL must start with http:// or https://")
    title = alert_data.get("title", "NetSentinel Security Alert")
    sev = alert_data.get("severity", "High")
    src = alert_data.get("src_ip", "unknown")
    exp = alert_data.get("explanation", "")
    text = f"[NetSentinel • {sev}] {title}\nSource: {src}\n{exp}"

    if "discord.com/api/webhooks" in url or kind == "discord":
        payload = {"content": text[:1900]}
    elif "hooks.slack.com" in url or kind == "slack":
        payload = {"text": text}
    else:
        payload = {"event": "netsentinel_alert", "alert": alert_data}

    async with httpx.AsyncClient(timeout=8.0) as client:
        resp = await client.post(url, json=payload)
        return {"ok": resp.status_code < 400, "status_code": resp.status_code}
