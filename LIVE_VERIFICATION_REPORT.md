# Live Market & Technical Verification Report — Systemd Sandbox Guard

- **Cycle:** 101 (2026-12-09 KST)
- **Domain Slug:** `systemd-service-sandboxing-auditor`
- **Status:** Stage 1 Scaffolding & Core Engine Verified

## 1. Live Browser Verification Sources
Verified via built-in browser (`AGENTCLIHUB_BROWSER_CLI`) on 2026-12-09:
1. **Official `systemd.exec(5)` Manual (systemd 262)** (`https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html`)
   - Confirmed authoritative sandboxing directives (`DynamicUser`, `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `ProtectKernelTunables`, `SystemCallFilter`, `CapabilityBoundingSet`).
2. **Official `systemd-analyze(1)` Manual** (`https://www.freedesktop.org/software/systemd/man/latest/systemd-analyze.html`)
   - Confirmed `systemd-analyze security` exposure scoring methodology for Linux service hardening.

## 2. Product Positioning & 8 `systemd` Sandboxing Rules
**Systemd Sandbox Guard** is a zero-dependency Python CLI + 100% client-side `.service` unit hardening auditor:
- `SYS-001` (CRITICAL): Service runs as `root` (missing `DynamicUser=yes` or non-root `User=`)
- `SYS-002` (CRITICAL): Missing `NoNewPrivileges=yes`
- `SYS-003` (HIGH): Missing or weak `ProtectSystem=` (requires `strict`/`full`)
- `SYS-004` (HIGH): Missing `ProtectHome=yes` or `PrivateTmp=yes`
- `SYS-005` (HIGH): Missing `ProtectKernelTunables=yes` / `ProtectControlGroups=yes`
- `SYS-006` (HIGH): Missing seccomp `SystemCallFilter=@system-service`
- `SYS-007` (MEDIUM): Unrestricted `CapabilityBoundingSet=` or missing `PrivateDevices=yes`
- `SYS-008` (MEDIUM): Missing `MemoryMax=` resource cap or `Restart=on-failure`

## 3. Zero-Cost Online Distribution & Monetization Path
- **Free Open-Core Distribution (Cycle 102):** GitHub Public Repo (`OnTechnologyCo/systemd-sandbox-guard`), GitHub Release ZIP, and 100% client-side GitHub Pages `.service` Unit Sandboxing Auditor.
- **Monetization:** Open-core freemium (GitHub Sponsors / Gumroad Pro Linux SecOps Pack: automated `systemctl edit` drop-in override generator, Ansible/Packer fleet auditor, CIS Linux Benchmark PDF evidence pack, and CI/CD SARIF gate).
