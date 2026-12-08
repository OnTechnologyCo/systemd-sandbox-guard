# Systemd Sandbox Guard

**Zero-Dependency Linux `systemd` `.service` Unit Sandboxing & Privilege Hardening Auditor.**

- **Live Privacy-Safe Web Auditor (100% Client-Side):** https://ontechnologyco.github.io/systemd-sandbox-guard/
- **Release ZIP:** https://github.com/OnTechnologyCo/systemd-sandbox-guard/releases/tag/v1.0.0

## Why Systemd Sandbox Guard?
Default Linux `.service` units run as `root` with full filesystem write access, shared `/tmp`, unrestricted kernel capabilities, and no seccomp syscall filters — scoring `EXPOSED` on `systemd-analyze security`. `systemd-sandbox-guard` audits `.service` unit files in CI/CD or directly in your browser with zero external dependencies.

## 8 `systemd.exec(5)` Sandboxing Rules
| Rule | Severity | Category | Check |
|---|---|---|---|
| `SYS-001` | CRITICAL | Privilege Isolation | Service runs as `root` (missing `DynamicUser=yes` or non-root `User=`) |
| `SYS-002` | CRITICAL | Privilege Escalation | Missing `NoNewPrivileges=yes` |
| `SYS-003` | HIGH | Filesystem Sandboxing | Missing or weak `ProtectSystem=` (requires `strict`/`full`) |
| `SYS-004` | HIGH | Directory Isolation | Missing `ProtectHome=yes` or `PrivateTmp=yes` |
| `SYS-005` | HIGH | Kernel Protection | Missing `ProtectKernelTunables=yes` / `ProtectControlGroups=yes` |
| `SYS-006` | HIGH | Seccomp Filtering | Missing `SystemCallFilter=@system-service` |
| `SYS-007` | MEDIUM | Capabilities & Devices | Unrestricted `CapabilityBoundingSet=` or missing `PrivateDevices=yes` |
| `SYS-008` | MEDIUM | Resource & Resilience | Missing `MemoryMax=` cap or `Restart=on-failure` |

## Quickstart (CLI)
```bash
python cli/systemd_sandbox_guard.py samples/hardened.service
python cli/systemd_sandbox_guard.py samples/exposed.service --json
```

## Run Tests
```bash
python -m unittest discover -v
```

## License
MIT
