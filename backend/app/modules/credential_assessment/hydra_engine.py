from __future__ import annotations
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from .result_parser import parse_hydra_results, redact_hydra_output

HYDRA_MODULES = {
    "ssh": "ssh",
    "telnet": "telnet",
    "ftp": "ftp",
    "http": "http-get",
    "https": "https-get",
}


def run_hydra_assessment(target: str, protocol: str, port: int, pairs: list[tuple[str, str]], timeout: int, delay: int, artifact_dir: str) -> dict:
    """Run a strictly bounded pairwise test; secrets exist only in a mode-0600 temporary file."""
    binary = shutil.which("hydra")
    if not binary:
        raise RuntimeError("THC-Hydra is not installed in the scan worker")
    root = Path(artifact_dir) / "credential-assessment"
    root.mkdir(parents=True, exist_ok=True)
    fd, path = tempfile.mkstemp(prefix="approved-pairs-", suffix=".txt", dir=str(root), text=True)
    os.chmod(path, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            for username, password in pairs:
                handle.write(f"{username}:{password}\n")
        module = HYDRA_MODULES[protocol]
        command = [binary, "-I", "-t", "1", "-W", str(delay), "-w", str(timeout), "-s", str(port), "-C", path]
        if protocol in ("http", "https"):
            command.extend(["-m", "/"])
        command.extend([target, module])
        completed = subprocess.run(command, capture_output=True, text=True, timeout=max(60, (timeout + delay) * len(pairs) + 20), check=False)
        combined = (completed.stdout or "") + "\n" + (completed.stderr or "")
        results = parse_hydra_results(combined)
        safe_output = redact_hydra_output(combined)
        tested = len(pairs)
        successful_names = {r["username"] for r in results}
        normalized_results = [
            {"username": username, "status": "successful" if username in successful_names else "failed", "password_exposed": False}
            for username, _ in pairs
        ]
        return {
            "returncode": completed.returncode,
            "accounts_tested": tested,
            "successful": len(successful_names),
            "failed": tested - len(successful_names),
            "results": normalized_results,
            "safe_output": safe_output,
        }
    finally:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
