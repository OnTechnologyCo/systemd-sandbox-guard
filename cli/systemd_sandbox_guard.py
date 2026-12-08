#!/usr/bin/env python3
"""Systemd Sandbox Guard — Zero-Dependency Linux systemd .service Unit Hardening Auditor."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Dict, List


SEVERITY_PENALTY = {
    "CRITICAL": 20,
    "HIGH": 15,
    "MEDIUM": 10,
    "LOW": 5,
}

TRUTHY = {"yes", "true", "1", "on"}


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    message: str
    remediation: str


def parse_service_section(unit_text: str) -> Dict[str, List[str]]:
    in_service = False
    opts: Dict[str, List[str]] = {}
    for raw in unit_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            in_service = line[1:-1].strip().lower() == "service"
            continue
        if in_service and "=" in line:
            k, v = line.split("=", 1)
            key = k.strip().lower()
            opts.setdefault(key, []).append(v.strip())
    return opts


def audit_systemd_unit(unit_text: str) -> Dict[str, Any]:
    opts = parse_service_section(unit_text)
    findings: List[Finding] = []

    def last(key: str) -> str:
        vals = opts.get(key, [])
        return vals[-1] if vals else ""

    def is_true(key: str) -> bool:
        return last(key).lower() in TRUTHY

    dynamic_user = is_true("dynamicuser")
    user_val = last("user").lower()

    # SYS-001: Non-root execution
    if not dynamic_user and (not user_val or user_val in {"root", "0"}):
        findings.append(
            Finding(
                rule_id="SYS-001",
                severity="CRITICAL",
                category="Privilege Isolation",
                message=f"Service runs as root (User='{user_val or 'unset'}', DynamicUser=false).",
                remediation="Set 'DynamicUser=yes' or a dedicated non-root 'User=appuser'.",
            )
        )

    # SYS-002: NoNewPrivileges
    if not is_true("nonewprivileges"):
        findings.append(
            Finding(
                rule_id="SYS-002",
                severity="CRITICAL",
                category="Privilege Escalation",
                message="Missing 'NoNewPrivileges=yes' (process can escalate via setuid/file capabilities).",
                remediation="Add 'NoNewPrivileges=yes' under [Service].",
            )
        )

    # SYS-003: ProtectSystem
    ps = last("protectsystem").lower()
    if not dynamic_user and ps not in {"strict", "full"}:
        findings.append(
            Finding(
                rule_id="SYS-003",
                severity="HIGH",
                category="Filesystem Sandboxing",
                message=f"ProtectSystem is '{ps or 'unset'}' (expected 'strict' or 'full').",
                remediation="Set 'ProtectSystem=strict' and whitelist writable state via 'StateDirectory=' or 'ReadWritePaths='.",
            )
        )

    # SYS-004: ProtectHome & PrivateTmp
    ph = last("protecthome").lower()
    missing_fs = []
    if not dynamic_user and ph not in (TRUTHY | {"read-only", "tmpfs"}):
        missing_fs.append("ProtectHome=yes")
    if not is_true("privatetmp"):
        missing_fs.append("PrivateTmp=yes")
    if missing_fs:
        findings.append(
            Finding(
                rule_id="SYS-004",
                severity="HIGH",
                category="Directory Isolation",
                message=f"Missing filesystem isolation directive(s): {', '.join(missing_fs)}.",
                remediation="Set 'ProtectHome=yes' and 'PrivateTmp=yes' to isolate user homes and /tmp.",
            )
        )

    # SYS-005: Kernel & cgroup protection
    missing_kern = []
    if not is_true("protectkerneltunables"):
        missing_kern.append("ProtectKernelTunables=yes")
    if not is_true("protectcontrolgroups"):
        missing_kern.append("ProtectControlGroups=yes")
    if missing_kern:
        findings.append(
            Finding(
                rule_id="SYS-005",
                severity="HIGH",
                category="Kernel Protection",
                message=f"Missing kernel/cgroup guard(s): {', '.join(missing_kern)}.",
                remediation="Add 'ProtectKernelTunables=yes', 'ProtectKernelModules=yes', and 'ProtectControlGroups=yes'.",
            )
        )

    # SYS-006: SystemCallFilter
    sc_filters = opts.get("systemcallfilter", [])
    if not sc_filters:
        findings.append(
            Finding(
                rule_id="SYS-006",
                severity="HIGH",
                category="Seccomp Filtering",
                message="No 'SystemCallFilter=' seccomp allowlist configured.",
                remediation="Add 'SystemCallFilter=@system-service' and 'SystemCallErrorNumber=EPERM'.",
            )
        )

    # SYS-007: CapabilityBoundingSet & PrivateDevices
    has_cap_bound = "capabilityboundingset" in opts
    has_priv_dev = is_true("privatedevices")
    if not has_cap_bound or not has_priv_dev:
        parts = []
        if not has_cap_bound:
            parts.append("CapabilityBoundingSet=")
        if not has_priv_dev:
            parts.append("PrivateDevices=yes")
        findings.append(
            Finding(
                rule_id="SYS-007",
                severity="MEDIUM",
                category="Capabilities & Devices",
                message=f"Missing capability/device restriction(s): {', '.join(parts)}.",
                remediation="Drop all unused Linux capabilities ('CapabilityBoundingSet=') and set 'PrivateDevices=yes'.",
            )
        )

    # SYS-008: MemoryMax & Restart
    missing_ops = []
    if not last("memorymax"):
        missing_ops.append("MemoryMax=")
    if not last("restart"):
        missing_ops.append("Restart=on-failure")
    if missing_ops:
        findings.append(
            Finding(
                rule_id="SYS-008",
                severity="MEDIUM",
                category="Resource & Resilience",
                message=f"Missing reliability/resource limit(s): {', '.join(missing_ops)}.",
                remediation="Set 'MemoryMax=512M' (appropriate to workload) and 'Restart=on-failure'.",
            )
        )

    penalty = sum(SEVERITY_PENALTY.get(f.severity, 10) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 85 and not any(f.severity == "CRITICAL" for f in findings):
        grade = "SANDBOXED_SAFE"
    elif score >= 50:
        grade = "MEDIUM_EXPOSURE"
    else:
        grade = "EXPOSED"

    return {
        "directiveCount": sum(len(v) for v in opts.values()),
        "score": score,
        "grade": grade,
        "findingCount": len(findings),
        "findings": [asdict(f) for f in findings],
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Systemd Sandbox Guard — Linux systemd .service Unit Hardening Auditor"
    )
    parser.add_argument("unit_file", help="Path to .service unit file")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output JSON report")
    parser.add_argument("--min-score", type=int, default=85, help="Minimum passing score (default: 85)")
    args = parser.parse_args(argv)

    path = Path(args.unit_file)
    if not path.is_file():
        print(f"Error: file not found: {path}", file=sys.stderr)
        return 2

    report = audit_systemd_unit(path.read_text(encoding="utf-8-sig"))
    report["file"] = str(path)

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Systemd Sandbox Guard — {path.name}")
        print(f"Directives: {report['directiveCount']} | Score: {report['score']}/100 ({report['grade']}) | Findings: {report['findingCount']}")
        if not report["findings"]:
            print("PASS: systemd .service unit satisfies all 8 sandboxing & hardening checks.")
        else:
            for f in report["findings"]:
                print(f"  [{f['severity']}] {f['rule_id']} ({f['category']}): {f['message']}")
                print(f"      Fix: {f['remediation']}")

    return 0 if report["score"] >= args.min_score else 1


if __name__ == "__main__":
    raise SystemExit(main())
