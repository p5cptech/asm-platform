from __future__ import annotations
import ipaddress
import shutil
import subprocess
import re
import tempfile
import os
import selectors
from collections import deque
from datetime import datetime, timezone
from xml.etree import ElementTree
from sqlalchemy import select
from ..database import SessionLocal
from ..models import NetworkAssessment, NetworkScope, NetworkSnapshot, NetworkDevice, NetworkService, ActivityLog, Finding
from ..modules.audit.vendors import identify_vendor, run_vendor_audit


def _append_log(row: NetworkAssessment, message: str):
    current = list(row.logs or [])
    current.append({"at": datetime.now(timezone.utc).isoformat(), "message": message[:1000]})
    row.logs = current


def run_network_assessment(assessment_id: int) -> dict:
    db = SessionLocal()
    try:
        assessment = db.get(NetworkAssessment, assessment_id)
        if not assessment:
            return {"status": "missing"}
        # A queued task may be redelivered after a worker restart. Never resurrect
        # an assessment that an administrator cancelled or that already terminated.
        if assessment.status != "queued":
            return {"assessment_id": assessment.id, "status": assessment.status, "skipped": True}
        scope = db.get(NetworkScope, assessment.scope_id)
        if not scope or scope.status != "authorized":
            assessment.status = "failed"
            assessment.error_message = "Authorization scope is no longer active"
            assessment.finished_at = datetime.now(timezone.utc)
            db.commit()
            return {"status": "failed"}
        target_ip_set = set()
        target_tokens = [x.strip() for x in assessment.target.split(",") if x.strip()]
        approved_network = ipaddress.ip_network(scope.cidr, strict=False) if scope.cidr else None
        approved_ips = {x.get("ip") for x in (scope.targets or [])}
        target_arguments = []
        total_addresses = 0
        for token in target_tokens:
            if "/" in token:
                network = ipaddress.ip_network(token, strict=False)
                if not approved_network or network.version != approved_network.version or not network.subnet_of(approved_network):
                    raise ValueError(f"Target {token} is outside the approved network scope")
                if network.num_addresses > 256:
                    raise ValueError("Network assessment is limited to 256 IP addresses per job")
                total_addresses += network.num_addresses
                target_ip_set.update(str(ip) for ip in network)
                target_arguments.append(str(network))
            else:
                ip = ipaddress.ip_address(token)
                if (approved_network and ip in approved_network) or str(ip) in approved_ips:
                    target_arguments.append(str(ip)); total_addresses += 1; target_ip_set.add(str(ip))
                else:
                    raise ValueError(f"Target {ip} is outside the approved network scope")
        if not target_arguments or total_addresses > 256:
            raise ValueError("Network assessment requires 1–256 explicitly authorized IP addresses")
        binary = shutil.which("nmap")
        if not binary:
            raise RuntimeError("Nmap is not installed in the scan worker")
        assessment.status = "running"
        assessment.progress = 10
        assessment.started_at = datetime.now(timezone.utc)
        _append_log(assessment, f"Starting authorized service enumeration for {assessment.target}")
        db.commit()
        command = [binary, "-sV", "-v", "-p-", "--open", "--stats-every", "5s", "-oX", "-", *target_arguments]
        # Keep XML on a temporary file so it cannot fill a pipe while Nmap runs;
        # consume Nmap's timing output continuously to persist real scan progress.
        stderr_tail = deque(maxlen=80)
        with tempfile.TemporaryFile(mode="w+t", encoding="utf-8") as xml_output:
            process = subprocess.Popen(command, stdout=xml_output, stderr=subprocess.PIPE)
            def handle_nmap_line(raw_line: str):
                line = raw_line.strip()
                if not line:
                    return
                stderr_tail.append(line)
                # Nmap may terminate progress updates with carriage returns,
                # so the stream reader below splits on both CR and LF.
                match = re.search(r"(?:About\s+)?([0-9]+(?:\.[0-9]+)?)%\s+done|percent=[\"']?([0-9]+(?:\.[0-9]+)?)", line, re.IGNORECASE)
                if match:
                    scan_pct = max(0.0, min(100.0, float(match.group(1) or match.group(2))))
                    next_progress = min(64, 10 + int(scan_pct * 0.54))
                    if next_progress > assessment.progress:
                        assessment.progress = next_progress
                        _append_log(assessment, f"Nmap port scan {scan_pct:.1f}% complete")
                        db.commit()
                elif line.startswith("Stats:"):
                    _append_log(assessment, line)
                    db.commit()

            if process.stderr is not None:
                selector = selectors.DefaultSelector()
                selector.register(process.stderr, selectors.EVENT_READ)
                pending = ""
                while selector.get_map():
                    events = selector.select(timeout=1)
                    if not events and process.poll() is not None:
                        break
                    for key, _ in events:
                        chunk = os.read(key.fd, 4096)
                        if not chunk:
                            selector.unregister(key.fileobj)
                            break
                        pending += chunk.decode("utf-8", errors="replace")
                        lines = re.split(r"[\r\n]+", pending)
                        pending = lines.pop()
                        for line in lines:
                            handle_nmap_line(line)
                if pending:
                    handle_nmap_line(pending)
                selector.close()
            return_code = process.wait()
            xml_output.seek(0)
            xml_text = xml_output.read()
        completed = subprocess.CompletedProcess(command, return_code, stdout=xml_text, stderr="\n".join(stderr_tail))
        assessment.progress = 65
        _append_log(assessment, "Nmap execution finished; parsing service and device inventory")
        db.commit()
        xml_start = (completed.stdout or "").find("<?xml")
        if xml_start < 0:
            raise RuntimeError((completed.stderr or completed.stdout or "Nmap produced no XML output")[:1000])
        root = ElementTree.fromstring(completed.stdout[xml_start:])
        hosts_seen = 0
        services_seen = 0
        parsed_hosts = root.findall("host")
        # Capture the current inventory before replacing observations for the
        # addresses in this run. The resulting change set is stored in history.
        previous_devices = db.scalars(select(NetworkDevice).where(NetworkDevice.scope_id == scope.id, NetworkDevice.ip_address.in_(target_ip_set))).all()
        previous_up = {d.ip_address for d in previous_devices if d.status == "up"}
        previous_services = set()
        for previous_device in previous_devices:
            for previous_service in db.scalars(select(NetworkService).where(NetworkService.device_id == previous_device.id)).all():
                previous_services.add((previous_device.ip_address, previous_service.port, previous_service.protocol))
            previous_device.status = "down"
            previous_device.hostname = ""
            previous_device.vendor = ""
            previous_device.os_name = ""
            db.query(NetworkService).filter(NetworkService.device_id == previous_device.id).delete(synchronize_session=False)
        db.flush()
        vendor_audit_rows = []
        vendor_ip_results = []
        up_addresses = []
        devices_by_ip = {}
        for host_index, host in enumerate(parsed_hosts, start=1):
            status = host.find("status")
            if status is None or status.attrib.get("state") != "up":
                continue
            addresses = host.findall("address")
            address = next((x.attrib.get("addr", "") for x in addresses if x.attrib.get("addrtype") in ("ipv4", "ipv6")), "")
            try:
                ip_obj = ipaddress.ip_address(address)
            except ValueError:
                continue
            if not ((approved_network and ip_obj in approved_network) or str(ip_obj) in approved_ips):
                continue
            hostnames_node = host.find("hostnames")
            hostname = next((x.attrib.get("name", "") for x in hostnames_node.findall("hostname")), "") if hostnames_node is not None else ""
            up_addresses.append(address)
            device = db.scalar(select(NetworkDevice).where(NetworkDevice.scope_id == scope.id, NetworkDevice.ip_address == address))
            if not device:
                device = NetworkDevice(scope_id=scope.id, ip_address=address)
                db.add(device)
                db.flush()
            devices_by_ip[address] = device
            device.hostname = hostname[:255]
            device.status = "up"
            device.last_seen = datetime.now(timezone.utc)
            os_match = host.find("os/osmatch")
            if os_match is not None:
                device.os_name = str(os_match.attrib.get("name", ""))[:160]
            vendor = next((x.attrib.get("vendor", "") for x in addresses if x.attrib.get("vendor")), "")
            if not vendor:
                ports = host.find("ports")
                if ports is not None:
                    for p in ports.findall("port"):
                        svc = p.find("service")
                        if svc is not None and svc.attrib.get("ostype"):
                            vendor = svc.attrib.get("ostype", "")
                            break
            hosts_seen += 1
            host_service_observations = []
            ports_node = host.find("ports")
            for port_node in (ports_node.findall("port") if ports_node is not None else []):
                state_node = port_node.find("state")
                service_node = port_node.find("service")
                if state_node is None or state_node.attrib.get("state") != "open":
                    continue
                service_node = service_node if service_node is not None else ElementTree.Element("service")
                port_num = int(port_node.attrib.get("portid", "0"))
                proto = port_node.attrib.get("protocol", "tcp")
                service = db.scalar(select(NetworkService).where(NetworkService.device_id == device.id, NetworkService.port == port_num, NetworkService.protocol == proto))
                if not service:
                    service = NetworkService(device_id=device.id, port=port_num, protocol=proto)
                    db.add(service)
                service.service_name = service_node.attrib.get("name", "unknown")[:100]
                service.product = service_node.attrib.get("product", "")[:160]
                service.version = service_node.attrib.get("version", "")[:160]
                service.state = "open"
                service.observed_at = datetime.now(timezone.utc)
                host_service_observations.append({"port": port_num, "protocol": proto, "service_name": service.service_name, "product": service.product, "version": service.version})
                services_seen += 1
            device.vendor = identify_vendor(host_service_observations, vendor)[:160]
            audit_rows = run_vendor_audit(device.vendor, host_service_observations)
            parse_progress = 65 + int(20 * host_index / max(1, len(parsed_hosts)))
            if parse_progress > assessment.progress:
                assessment.progress = parse_progress
                db.commit()
            for audit_row in audit_rows:
                vendor_audit_rows.append({"ip_address": address, "hostname": hostname, "vendor": device.vendor, **audit_row})
            vendor_ip_results.append({"ip_address": address, "hostname": hostname, "vendor": device.vendor or "Unknown", "service_count": len(host_service_observations), "services": host_service_observations, "observations": audit_rows, "status": "observations" if audit_rows else "no_vendor_observation"})
        snmp_results = []
        snmp_per_ip = []
        snmp_status = "not_requested"
        if assessment.snmp_public_check:
            snmpget = shutil.which("snmpget")
            if not snmpget:
                snmp_status = "tool_missing"
                snmp_per_ip = [{"ip_address": address, "status": "tool_missing", "title": "snmpget is not installed on the worker"} for address in up_addresses]
            else:
                snmp_status = "completed"
                _append_log(assessment, f"Starting read-only SNMPv2c public-community verification against {len(up_addresses)} Nmap-up host(s) in the authorized target")
                db.commit()
                for index, address in enumerate(up_addresses, start=1):
                    assessment.progress = 85 + int(10 * index / max(1, len(up_addresses)))
                    db.commit()
                    _append_log(assessment, f"SNMP probe {index}/{len(up_addresses)}: {address}")
                    try:
                        check = subprocess.run(
                            [snmpget, "-v2c", "-c", "public", "-t", "2", "-r", "0", "-Oqv", address, "1.3.6.1.2.1.1.1.0"],
                            capture_output=True, text=True, timeout=5, check=False,
                        )
                        if check.returncode == 0:
                            result = {"ip_address": address, "protocol": "SNMPv2c", "community": "public", "accepted": True, "severity": "high", "title": "Default SNMP community accepted", "status": "accepted", "access": "read", "oid": "1.3.6.1.2.1.1.1.0 (sysDescr)", "sys_descr": (check.stdout or "").strip().strip('"')[:500]}
                            try:
                                routeros = subprocess.run([snmpget, "-v2c", "-c", "public", "-t", "2", "-r", "0", "-Oqv", address, "1.3.6.1.4.1.14988.1.1.4.4.0"], capture_output=True, text=True, timeout=5, check=False)
                            except subprocess.TimeoutExpired:
                                routeros = None
                            if routeros and routeros.returncode == 0 and routeros.stdout.strip():
                                version = routeros.stdout.strip().strip('"')[:80]
                                result["routeros_version"] = version
                                device = devices_by_ip.get(address)
                                if device:
                                    device.vendor = "MikroTik"
                                    device.os_name = f"RouterOS {version}"[:160]
                                _append_log(assessment, f"RouterOS version on {address}: {version}")
                            snmp_results.append(result); snmp_per_ip.append(result)
                            _append_log(assessment, f"SNMPv2c public community accepted by {address}")
                        else:
                            snmp_per_ip.append({"ip_address": address, "protocol": "SNMPv2c", "community": "public", "accepted": False, "status": "no_response", "title": "No response to read-only public-community probe"})
                    except subprocess.TimeoutExpired:
                        snmp_per_ip.append({"ip_address": address, "protocol": "SNMPv2c", "community": "public", "accepted": False, "status": "timeout", "title": "SNMP probe timed out"})
        # Promote concrete service-exposure observations to the platform Findings catalogue.
        # Stable fingerprints prevent duplicate rows when the same device is scanned again.
        for observation in vendor_audit_rows:
            fingerprint = f"network-vendor:{observation['ip_address']}:{observation['title']}"[:255]
            finding = db.scalar(select(Finding).where(Finding.fingerprint == fingerprint))
            if finding is None:
                db.add(Finding(
                    asset_id=None, title=observation["title"][:255], category="network_vendor_audit",
                    severity=observation.get("severity", "informational"), source="adr-network-audit",
                    status="needs_validation", confidence="observed",
                    description=observation.get("recommendation", "Review this network service observation."),
                    evidence={"ip_address": observation["ip_address"], "hostname": observation.get("hostname", ""), "vendor": observation.get("vendor", "Unknown"), "evidence": observation.get("evidence", ""), "assessment_id": assessment.id},
                    fingerprint=fingerprint,
                ))
            else:
                finding.last_seen = datetime.now(timezone.utc)
                finding.severity = observation.get("severity", finding.severity)
                finding.evidence = {"ip_address": observation["ip_address"], "hostname": observation.get("hostname", ""), "vendor": observation.get("vendor", "Unknown"), "evidence": observation.get("evidence", ""), "assessment_id": assessment.id}
        for observation in snmp_results:
            fingerprint = f"network-snmp-public:{observation['ip_address']}"[:255]
            finding = db.scalar(select(Finding).where(Finding.fingerprint == fingerprint))
            if finding is None:
                db.add(Finding(
                    asset_id=None, title="Default SNMPv2c public community accepted", category="snmp_security",
                    severity="high", source="adr-snmp-audit", status="needs_validation", confidence="observed",
                    description="The device returned its system description using the default SNMPv2c public community. Restrict SNMP access and migrate to SNMPv3 where supported.",
                    evidence={"ip_address": observation["ip_address"], "oid": "1.3.6.1.2.1.1.1.0", "assessment_id": assessment.id},
                    fingerprint=fingerprint,
                ))
            else:
                finding.last_seen = datetime.now(timezone.utc)
                finding.evidence = {"ip_address": observation["ip_address"], "oid": "1.3.6.1.2.1.1.1.0", "assessment_id": assessment.id}
        severities = [str(x.get("severity", "informational")).lower() for x in vendor_audit_rows]
        if snmp_results:
            severities.extend(["high"] * len(snmp_results))
        risk_level = next((severity for severity in ("critical", "high", "medium", "low", "informational") if severity in severities), "no_observation")
        current_up = set(up_addresses)
        db.flush()
        current_services = set()
        for address in current_up:
            device = devices_by_ip.get(address)
            if device:
                current_services.update((address, service.port, service.protocol) for service in db.scalars(select(NetworkService).where(NetworkService.device_id == device.id)).all())
        changes = {
            "new_devices": sorted(current_up - previous_up),
            "resolved_devices": sorted(previous_up - current_up),
            "new_services": [{"ip_address": ip, "port": port, "protocol": protocol} for ip, port, protocol in sorted(current_services - previous_services)],
            "resolved_services": [{"ip_address": ip, "port": port, "protocol": protocol} for ip, port, protocol in sorted(previous_services - current_services)],
        }
        assessment.progress = 100
        assessment.status = "completed" if completed.returncode in (0, 1) else "failed"
        assessment.summary = {
            "hosts_up": hosts_seen, "open_services": services_seen, "scanner": "nmap",
            "profile": "-sV -v -p- --open", "ports_profile": "All TCP ports (1-65535); report open ports only",
            "risk_level": risk_level,
            "changes": changes,
            "vendor_audit": vendor_audit_rows,
            "vendor_audit_per_ip": vendor_ip_results,
            "snmp_audit": {"status": snmp_status, "tested_hosts": len(up_addresses) if assessment.snmp_public_check else 0, "public_community_accepted": snmp_results, "per_ip_results": snmp_per_ip},
        }
        if assessment.status == "failed":
            assessment.error_message = (completed.stderr or "Nmap completed with a non-standard exit code")[:1000]
        _append_log(assessment, f"Completed: {hosts_seen} hosts up, {services_seen} open services")
        assessment.finished_at = datetime.now(timezone.utc)
        # Immutable point-in-time snapshot: inventory and per-IP audit evidence as of this run.
        snapshot_inventory = []
        snapshot_devices = db.scalars(select(NetworkDevice).where(NetworkDevice.scope_id == scope.id).order_by(NetworkDevice.ip_address)).all()
        for snap_device in snapshot_devices:
            snap_services = db.scalars(select(NetworkService).where(NetworkService.device_id == snap_device.id).order_by(NetworkService.port)).all()
            snapshot_description = next((x.get("description", "") for x in (scope.targets or []) if x.get("ip") == snap_device.ip_address), "")
            snapshot_inventory.append({"ip_address": snap_device.ip_address, "description": snapshot_description, "hostname": snap_device.hostname, "vendor": snap_device.vendor, "os_name": snap_device.os_name, "status": snap_device.status, "services": [{"port": x.port, "protocol": x.protocol, "service_name": x.service_name, "product": x.product, "version": x.version, "state": x.state} for x in snap_services]})
        db.add(NetworkSnapshot(scope_id=scope.id, assessment_id=assessment.id, summary=dict(assessment.summary or {}), inventory=snapshot_inventory, vendor_audit=list(vendor_audit_rows), snmp_audit=dict(assessment.summary.get("snmp_audit", {}))))
        db.add(ActivityLog(actor=assessment.requested_by, action="network_assessment_completed", resource_type="network_assessment", resource_id=str(assessment.id), details=assessment.summary))
        db.commit()
        # Best-effort exposure alert: newly-observed open services since the last run.
        try:
            new_services = changes.get("new_services") or []
            if new_services:
                from .notifications import dispatch_event
                items = [
                    {"cve_id": "", "severity": "info", "cvss_score": None,
                     "asset": f"{s.get('ip_address')}:{s.get('port')}/{s.get('protocol')}"}
                    for s in new_services
                ]
                dispatch_event(
                    db, "new_exposure",
                    f"{len(new_services)} new network service(s) exposed",
                    f"Network assessment of {assessment.target} found {len(new_services)} newly-open service(s).",
                    items,
                )
        except Exception:
            pass
        return {"assessment_id": assessment.id, "status": assessment.status, **assessment.summary}
    except Exception as exc:
        row = db.get(NetworkAssessment, assessment_id)
        if row:
            row.status = "failed"
            row.error_message = str(exc)[:1000]
            row.finished_at = datetime.now(timezone.utc)
            _append_log(row, f"Assessment failed: {str(exc)[:300]}")
            db.commit()
        return {"assessment_id": assessment_id, "status": "failed", "error": str(exc)[:300]}
    finally:
        db.close()
