from __future__ import annotations
import ipaddress
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from ..config import settings
from ..database import SessionLocal
from ..models import TrafficCapture, NetworkScope, ActivityLog


def run_traffic_capture(capture_id: int) -> dict:
    db = SessionLocal()
    try:
        row = db.get(TrafficCapture, capture_id)
        if not row:
            return {"status": "missing", "capture_id": capture_id}
        scope = db.get(NetworkScope, row.scope_id)
        if not scope or scope.status != "authorized":
            row.status = "failed"; row.error_message = "Authorization scope is no longer active"; row.finished_at = datetime.now(timezone.utc); db.commit()
            return {"status": "failed", "capture_id": capture_id}
        network = ipaddress.ip_network(row.target, strict=False)
        approved = ipaddress.ip_network(scope.cidr, strict=False) if scope.cidr else None
        allowed_ips = {x.get("ip") for x in (scope.targets or [])}
        if not ((approved and network.version == approved.version and network.subnet_of(approved)) or (network.num_addresses == 1 and str(network.network_address) in allowed_ips)) or network.num_addresses > 256:
            raise ValueError("Capture target is outside the approved scope or exceeds 256 IPs")
        binary = shutil.which("tcpdump")
        if not binary:
            raise RuntimeError("tcpdump is not installed in the scan worker")
        artifact_dir = Path(settings.artifact_dir) / "network-captures"
        artifact_dir.mkdir(parents=True, exist_ok=True)
        path = artifact_dir / f"capture-{capture_id}.pcap"
        row.status = "running"; row.started_at = datetime.now(timezone.utc); row.artifact_name = path.name
        db.commit()
        # Full packet capture for the configured bounded duration.
        command = [shutil.which("timeout") or "timeout", "--signal=INT", str(row.duration_seconds), binary, "-i", row.interface or "any", "-nn", "-s", "0", "-U", "-w", str(path), f"net {network}"]
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=row.duration_seconds + 60, check=False)
        except subprocess.TimeoutExpired as exc:
            stderr = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else str(exc.stderr or "")
            status_text = stderr
            rc = 124
        else:
            status_text = result.stderr or ""
            rc = result.returncode
        match = re.search(r"(\d+) packets captured", status_text)
        row.packet_count = int(match.group(1)) if match else 0
        row.capture_size = path.stat().st_size if path.exists() else 0
        row.status = "completed" if path.exists() and row.capture_size > 24 and rc in (0, 124, 130) else "failed"
        row.error_message = "" if row.status == "completed" else (status_text[-700:] or "tcpdump produced no capture file")
        row.finished_at = datetime.now(timezone.utc)
        db.add(ActivityLog(actor=row.requested_by, action="network_traffic_capture_completed", resource_type="traffic_capture", resource_id=str(row.id), details={"target": row.target, "packet_count": row.packet_count, "capture_size": row.capture_size, "artifact_name": row.artifact_name}))
        db.commit()
        return {"capture_id": row.id, "status": row.status, "packet_count": row.packet_count, "capture_size": row.capture_size}
    except Exception as exc:
        row = db.get(TrafficCapture, capture_id)
        if row:
            row.status = "failed"; row.error_message = str(exc)[:1000]; row.finished_at = datetime.now(timezone.utc); db.commit()
        return {"capture_id": capture_id, "status": "failed", "error": str(exc)[:300]}
    finally:
        db.close()
