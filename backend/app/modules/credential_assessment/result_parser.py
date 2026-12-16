from __future__ import annotations
import re


def parse_hydra_results(output: str) -> list[dict]:
    """Return usernames and status only. Never return or persist password strings."""
    results: list[dict] = []
    pattern = re.compile(r"\[\d+\]\[[^\]]+\]\s+host:\s+\S+\s+login:\s+(\S+)\s+password:\s+\S+", re.I)
    for match in pattern.finditer(output or ""):
        username = match.group(1)[:80]
        if username not in [r["username"] for r in results]:
            results.append({"username": username, "status": "successful", "password_exposed": False})
    return results


def redact_hydra_output(output: str) -> str:
    text = output or ""
    text = re.sub(r"(login:\s*\S+\s+password:)\s*\S+", r"\1 [REDACTED]", text, flags=re.I)
    return text[:4000]
