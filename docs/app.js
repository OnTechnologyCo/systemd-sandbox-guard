(function () {
  "use strict";

  const SEVERITY_PENALTY = { CRITICAL: 20, HIGH: 15, MEDIUM: 10, LOW: 5 };
  const TRUTHY = new Set(["yes", "true", "1", "on"]);

  const SAMPLE_EXPOSED = [
    "[Unit]",
    "Description=Legacy Exposed Worker",
    "After=network.target",
    "",
    "[Service]",
    "Type=simple",
    "User=root",
    "ExecStart=/usr/local/bin/legacy-worker",
    "",
    "[Install]",
    "WantedBy=multi-user.target"
  ].join("\n");

  const SAMPLE_HARDENED = [
    "[Unit]",
    "Description=Acme Hardened API Worker",
    "After=network-online.target",
    "",
    "[Service]",
    "Type=simple",
    "ExecStart=/usr/local/bin/acme-worker",
    "DynamicUser=yes",
    "NoNewPrivileges=yes",
    "ProtectSystem=strict",
    "ProtectHome=yes",
    "PrivateTmp=yes",
    "PrivateDevices=yes",
    "ProtectKernelTunables=yes",
    "ProtectKernelModules=yes",
    "ProtectControlGroups=yes",
    "CapabilityBoundingSet=",
    "SystemCallFilter=@system-service",
    "SystemCallErrorNumber=EPERM",
    "StateDirectory=acme-worker",
    "MemoryMax=512M",
    "Restart=on-failure",
    "",
    "[Install]",
    "WantedBy=multi-user.target"
  ].join("\n");

  function parseServiceSection(unitText) {
    let inService = false;
    const opts = {};
    let total = 0;
    String(unitText || "").split(/\r?\n/).forEach(function (raw) {
      const line = raw.trim();
      if (!line || line.startsWith("#") || line.startsWith(";")) return;
      if (line.startsWith("[") && line.endsWith("]")) {
        inService = line.slice(1, -1).trim().toLowerCase() === "service";
        return;
      }
      if (inService) {
        const idx = line.indexOf("=");
        if (idx > 0) {
          const key = line.slice(0, idx).trim().toLowerCase();
          const val = line.slice(idx + 1).trim();
          if (!opts[key]) opts[key] = [];
          opts[key].push(val);
          total += 1;
        }
      }
    });
    return { opts: opts, total: total };
  }

  function auditUnit(unitText) {
    const parsed = parseServiceSection(unitText);
    const opts = parsed.opts;
    const findings = [];

    function last(key) {
      return opts[key] && opts[key].length > 0 ? opts[key][opts[key].length - 1] : "";
    }
    function isTrue(key) {
      return TRUTHY.has(last(key).toLowerCase());
    }

    const dynamicUser = isTrue("dynamicuser");
    const userVal = last("user").toLowerCase();

    if (!dynamicUser && (!userVal || userVal === "root" || userVal === "0")) {
      findings.push({
        rule_id: "SYS-001",
        severity: "CRITICAL",
        category: "Privilege Isolation",
        message: "Service runs as root (User='" + (userVal || "unset") + "', DynamicUser=false).",
        remediation: "Set 'DynamicUser=yes' or a dedicated non-root 'User=appuser'."
      });
    }

    if (!isTrue("nonewprivileges")) {
      findings.push({
        rule_id: "SYS-002",
        severity: "CRITICAL",
        category: "Privilege Escalation",
        message: "Missing 'NoNewPrivileges=yes' (process can escalate via setuid/file capabilities).",
        remediation: "Add 'NoNewPrivileges=yes' under [Service]."
      });
    }

    const ps = last("protectsystem").toLowerCase();
    if (!dynamicUser && ps !== "strict" && ps !== "full") {
      findings.push({
        rule_id: "SYS-003",
        severity: "HIGH",
        category: "Filesystem Sandboxing",
        message: "ProtectSystem is '" + (ps || "unset") + "' (expected 'strict' or 'full').",
        remediation: "Set 'ProtectSystem=strict' and whitelist writable state via 'StateDirectory=' or 'ReadWritePaths='."
      });
    }

    const ph = last("protecthome").toLowerCase();
    const missingFs = [];
    if (!dynamicUser && !TRUTHY.has(ph) && ph !== "read-only" && ph !== "tmpfs") {
      missingFs.push("ProtectHome=yes");
    }
    if (!isTrue("privatetmp")) missingFs.push("PrivateTmp=yes");
    if (missingFs.length > 0) {
      findings.push({
        rule_id: "SYS-004",
        severity: "HIGH",
        category: "Directory Isolation",
        message: "Missing filesystem isolation directive(s): " + missingFs.join(", ") + ".",
        remediation: "Set 'ProtectHome=yes' and 'PrivateTmp=yes' to isolate user homes and /tmp."
      });
    }

    const missingKern = [];
    if (!isTrue("protectkerneltunables")) missingKern.push("ProtectKernelTunables=yes");
    if (!isTrue("protectcontrolgroups")) missingKern.push("ProtectControlGroups=yes");
    if (missingKern.length > 0) {
      findings.push({
        rule_id: "SYS-005",
        severity: "HIGH",
        category: "Kernel Protection",
        message: "Missing kernel/cgroup guard(s): " + missingKern.join(", ") + ".",
        remediation: "Add 'ProtectKernelTunables=yes', 'ProtectKernelModules=yes', and 'ProtectControlGroups=yes'."
      });
    }

    if (!opts.systemcallfilter || opts.systemcallfilter.length === 0) {
      findings.push({
        rule_id: "SYS-006",
        severity: "HIGH",
        category: "Seccomp Filtering",
        message: "No 'SystemCallFilter=' seccomp allowlist configured.",
        remediation: "Add 'SystemCallFilter=@system-service' and 'SystemCallErrorNumber=EPERM'."
      });
    }

    const hasCapBound = Object.prototype.hasOwnProperty.call(opts, "capabilityboundingset");
    const hasPrivDev = isTrue("privatedevices");
    if (!hasCapBound || !hasPrivDev) {
      const parts = [];
      if (!hasCapBound) parts.push("CapabilityBoundingSet=");
      if (!hasPrivDev) parts.push("PrivateDevices=yes");
      findings.push({
        rule_id: "SYS-007",
        severity: "MEDIUM",
        category: "Capabilities & Devices",
        message: "Missing capability/device restriction(s): " + parts.join(", ") + ".",
        remediation: "Drop all unused Linux capabilities ('CapabilityBoundingSet=') and set 'PrivateDevices=yes'."
      });
    }

    const missingOps = [];
    if (!last("memorymax")) missingOps.push("MemoryMax=");
    if (!last("restart")) missingOps.push("Restart=on-failure");
    if (missingOps.length > 0) {
      findings.push({
        rule_id: "SYS-008",
        severity: "MEDIUM",
        category: "Resource & Resilience",
        message: "Missing reliability/resource limit(s): " + missingOps.join(", ") + ".",
        remediation: "Set 'MemoryMax=512M' (appropriate to workload) and 'Restart=on-failure'."
      });
    }

    const penalty = findings.reduce(function (acc, f) {
      return acc + (SEVERITY_PENALTY[f.severity] || 10);
    }, 0);
    const score = Math.max(0, 100 - penalty);
    const hasCritical = findings.some(function (f) { return f.severity === "CRITICAL"; });
    const grade = score >= 85 && !hasCritical ? "SANDBOXED_SAFE" : score >= 50 ? "MEDIUM_EXPOSURE" : "EXPOSED";

    return { directiveCount: parsed.total, score: score, grade: grade, findings: findings };
  }

  function renderAudit(unitText) {
    const report = auditUnit(unitText);
    const banner = document.getElementById("scoreBanner");
    const list = document.getElementById("findingsList");
    const meta = document.getElementById("metaBadge");

    while (list.firstChild) list.removeChild(list.firstChild);

    meta.textContent = "Directives: " + report.directiveCount;
    banner.className = "score-banner " + (report.grade === "SANDBOXED_SAFE" ? "pass" : report.grade === "MEDIUM_EXPOSURE" ? "warn" : "fail");
    banner.textContent = "Systemd Sandbox Score: " + report.score + "/100 (" + report.grade + ") · " + report.findings.length + " finding(s)";

    if (report.findings.length === 0) {
      const li = document.createElement("li");
      li.className = "finding-item";
      li.textContent = "PASS: All 8 systemd.exec(5) sandboxing & privilege hardening checks satisfied.";
      list.appendChild(li);
      return;
    }

    report.findings.forEach(function (f) {
      const li = document.createElement("li");
      li.className = "finding-item";

      const head = document.createElement("div");
      head.className = "finding-head";

      const sev = document.createElement("span");
      sev.className = "sev sev-" + f.severity;
      sev.textContent = f.severity;

      const title = document.createElement("span");
      title.textContent = f.rule_id + " · " + f.category;

      head.appendChild(sev);
      head.appendChild(title);

      const msg = document.createElement("p");
      msg.className = "finding-msg";
      msg.textContent = f.message;

      const fix = document.createElement("p");
      fix.className = "finding-fix";
      fix.textContent = "Fix: " + f.remediation;

      li.appendChild(head);
      li.appendChild(msg);
      li.appendChild(fix);
      list.appendChild(li);
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    const input = document.getElementById("unitInput");
    document.getElementById("auditBtn").addEventListener("click", function () {
      renderAudit(input.value);
    });
    document.getElementById("loadExposedBtn").addEventListener("click", function () {
      input.value = SAMPLE_EXPOSED;
      renderAudit(input.value);
    });
    document.getElementById("loadHardenedBtn").addEventListener("click", function () {
      input.value = SAMPLE_HARDENED;
      renderAudit(input.value);
    });
    document.getElementById("fileInput").addEventListener("change", function (ev) {
      const file = ev.target.files && ev.target.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = function () {
        input.value = String(reader.result || "");
        renderAudit(input.value);
      };
      reader.readAsText(file);
    });

    input.value = SAMPLE_EXPOSED;
    renderAudit(input.value);
  });
})();
