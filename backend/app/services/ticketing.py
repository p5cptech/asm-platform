"""Push findings to an external issue tracker (generic webhook, GitHub, Jira).

Only destinations the admin configures are contacted, using the admin's own
credentials. A push is always explicit (operator action per finding). Returns a
ticket URL/reference to store on the finding; never raises on transport errors.
"""
from __future__ import annotations

import base64
import json
import urllib.request


def _body_for(finding: dict) -> str:
    lines = [
        f"**Severity:** {finding.get('severity')}",
        f"**Category:** {finding.get('category')}",
        f"**Affected:** {finding.get('affected') or finding.get('host') or '-'}",
        f"**Source:** {finding.get('source')} ({finding.get('confidence')})",
        "",
        finding.get("description") or "",
        "",
        "```json",
        json.dumps(finding.get("evidence") or {}, indent=2)[:3000],
        "```",
        "",
        f"_Filed from ADR ASM · finding #{finding.get('id')}_",
    ]
    return "\n".join(lines)


def _post(url: str, payload: dict, headers: dict, timeout: int = 12) -> tuple[bool, dict | str]:
    if not isinstance(url, str) or not url.lower().startswith(("http://", "https://")):
        return False, f"invalid URL (must start with http:// or https://): {url!r}"
    try:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, method="POST")
        req.add_header("Content-Type", "application/json")
        for k, v in headers.items():
            req.add_header(k, v)
    except Exception as exc:  # noqa: BLE001 — malformed URL/headers must not crash the caller
        return False, f"could not build request: {str(exc)[:200]}"
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (admin-configured)
            raw = resp.read().decode("utf-8", "replace")
            try:
                return True, json.loads(raw)
            except json.JSONDecodeError:
                return True, raw
    except Exception as exc:  # noqa: BLE001
        detail = str(exc)[:300]
        try:
            detail = exc.read().decode("utf-8", "replace")[:300]  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            pass
        return False, detail


def create_ticket(integration, finding: dict) -> dict:
    """Returns {ok, url, ref, detail}."""
    cfg = integration.config or {}
    title = f"[{str(finding.get('severity', '')).upper()}] {finding.get('title', 'Security finding')}"[:200]
    body = _body_for(finding)
    provider = integration.provider

    if provider == "github":
        repo = cfg.get("repo", "")  # owner/name
        token = cfg.get("token", "")
        if not repo or not token:
            return {"ok": False, "detail": "GitHub integration needs repo and token"}
        ok, res = _post(
            f"https://api.github.com/repos/{repo}/issues",
            {"title": title, "body": body, "labels": ["asm", f"severity:{finding.get('severity')}"]},
            {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
             "User-Agent": "adr-asm"},
        )
        if ok and isinstance(res, dict):
            return {"ok": True, "url": res.get("html_url", ""), "ref": f"#{res.get('number', '')}", "detail": "created"}
        return {"ok": False, "detail": res if isinstance(res, str) else json.dumps(res)[:300]}

    if provider == "jira":
        base = (cfg.get("base_url", "") or "").rstrip("/")
        email, token = cfg.get("email", ""), cfg.get("token", "")
        project = cfg.get("project_key", "")
        if not base or not email or not token or not project:
            return {"ok": False, "detail": "Jira integration needs base_url, email, token and project_key"}
        auth = base64.b64encode(f"{email}:{token}".encode()).decode()
        ok, res = _post(
            f"{base}/rest/api/2/issue",
            {"fields": {"project": {"key": project}, "summary": title,
                        "description": body, "issuetype": {"name": cfg.get("issue_type", "Task")}}},
            {"Authorization": f"Basic {auth}"},
        )
        if ok and isinstance(res, dict) and res.get("key"):
            return {"ok": True, "url": f"{base}/browse/{res['key']}", "ref": res["key"], "detail": "created"}
        return {"ok": False, "detail": res if isinstance(res, str) else json.dumps(res)[:300]}

    # Generic webhook
    url = cfg.get("url", "")
    if not url:
        return {"ok": False, "detail": "Webhook integration needs a URL"}
    headers = {str(k): str(v) for k, v in (cfg.get("headers") or {}).items()}
    ok, res = _post(url, {"title": title, "body": body, "finding": finding}, headers)
    if ok:
        ref = ""
        if isinstance(res, dict):
            ref = str(res.get("key") or res.get("id") or res.get("number") or "")
        return {"ok": True, "url": (res.get("url", "") if isinstance(res, dict) else ""), "ref": ref, "detail": "posted"}
    return {"ok": False, "detail": res if isinstance(res, str) else json.dumps(res)[:300]}
