/* Sentinel Leak Investigator — Frontend Controller */

const state = {
  activeView: "overview",
  dashboard: null,
  evidence: { files: [], audit_trail: [] },
  activeCaseId: null,
  activeCase: null,
  explorerEvents: [],
  selectedFiles: [],
  pollingTimer: null,
};

const SOURCE_LABELS = {
  auth_vpn: "Auth / VPN",
  file_activity: "File / Internal",
  email: "Email",
  network_proxy: "Network / Proxy",
};

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatBytes(bytes) {
  const num = Number(bytes || 0);
  if (num < 1024) return `${num} B`;
  if (num < 1024 * 1024) return `${(num / 1024).toFixed(1)} KB`;
  return `${(num / (1024 * 1024)).toFixed(2)} MB`;
}

function showToast(message, isError = false) {
  const el = document.getElementById("toastBanner");
  el.textContent = message;
  el.className = isError ? "toast error" : "toast";
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => el.classList.add("hidden"), 5000);
}

async function apiFetch(url, options = {}) {
  const res = await fetch(url, options);
  const contentType = res.headers.get("content-type") || "";
  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    if (contentType.includes("application/json")) {
      const errData = await res.json();
      msg = errData.error || msg;
    }
    throw new Error(msg);
  }
  if (contentType.includes("application/json")) {
    return res.json();
  }
  return res.text();
}

function switchView(viewName) {
  state.activeView = viewName;
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.view === viewName);
  });
  document.querySelectorAll(".view-panel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === `view-${viewName}`);
  });
  document.getElementById("sidebar").classList.remove("open");

  if (viewName === "ingest") loadEvidence();
  if (viewName === "explorer") loadExplorer();
  if (viewName === "cases" && state.activeCaseId)
    loadCaseDetail(state.activeCaseId);
}

/* ---------------- Pipeline & Dashboard ---------------- */

async function refreshAll() {
  try {
    const [dash, evData] = await Promise.all([
      apiFetch("/api/dashboard"),
      apiFetch("/api/evidence"),
    ]);
    state.dashboard = dash;
    state.evidence = evData;
    renderDashboard();
    renderEvidence();
    renderCaseList();

    if (dash.cases && dash.cases.length > 0) {
      const stillExists = dash.cases.some((c) => c.id === state.activeCaseId);
      const targetId = stillExists ? state.activeCaseId : dash.cases[0].id;
      await loadCaseDetail(targetId);
    } else {
      state.activeCaseId = null;
      state.activeCase = null;
      renderCaseDetail();
    }

    await loadExplorer();
  } catch (err) {
    showToast(err.message, true);
  }
}

function renderDashboard() {
  const dash = state.dashboard;
  if (!dash) return;
  const k = dash.kpis;

  document.getElementById("kpiActiveAlerts").textContent = k.active_alerts;
  document.getElementById("kpiHighRiskUsers").textContent = k.high_risk_users;
  document.getElementById("kpiFlaggedEmails").textContent = k.flagged_emails;
  document.getElementById("kpiLeakedFiles").textContent = k.leaked_files;

  document.getElementById("kpiTotalEventsSub").textContent =
    `${k.total_events} total normalized events`;
  document.getElementById("kpiCasesSub").textContent =
    `${k.correlated_cases} correlated leak cases`;
  document.getElementById("kpiIntegritySub").textContent =
    `${k.verified_evidence_files}/${k.evidence_files} evidence files verified`;

  // Pipeline Ribbon
  document.getElementById("pipeIngestStat").textContent =
    `${k.evidence_files} files • ${k.total_events} events`;
  document.getElementById("pipeDetectStat").textContent =
    `${k.active_alerts} flagged alerts`;
  document.getElementById("pipeCorrelateStat").textContent =
    `${k.correlated_cases} attack chains`;

  const workerPill = document.getElementById("workerStatusPill");
  const workerText = document.getElementById("workerStatusText");
  if (
    dash.latest_job &&
    (dash.latest_job.status === "QUEUED" ||
      dash.latest_job.status === "RUNNING")
  ) {
    workerPill.classList.add("busy");
    workerText.textContent = `${dash.latest_job.stage}...`;
  } else {
    workerPill.classList.remove("busy");
    workerText.textContent = dash.latest_job
      ? `Last job: ${dash.latest_job.status}`
      : "Workers Idle";
  }

  // 4 Focus Areas bars
  const srcContainer = document.getElementById("sourceBreakdownContainer");
  const maxSrc = Math.max(1, ...dash.source_breakdown.map((s) => s.total));
  srcContainer.innerHTML = dash.source_breakdown
    .map((s) => {
      const pct = Math.round((s.total / maxSrc) * 100);
      return `
        <div class="bar-row">
          <div class="bar-row-top">
            <strong>${escapeHtml(s.label)}</strong>
            <span class="muted">${s.flagged} flagged / ${s.total} events</span>
          </div>
          <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
        </div>
      `;
    })
    .join("");

  // Severity bars
  const sevContainer = document.getElementById("severityDistributionContainer");
  const sevMap = dash.severity_distribution || {};
  const maxSev = Math.max(1, ...Object.values(sevMap));
  const sevClasses = {
    CRITICAL: "crit",
    HIGH: "high",
    MEDIUM: "med",
    LOW: "low",
    INFO: "info",
  };
  sevContainer.innerHTML = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    .map((sev) => {
      const count = sevMap[sev] || 0;
      const pct = Math.round((count / maxSev) * 100);
      return `
        <div class="bar-row">
          <div class="bar-row-top">
            <span><span class="badge badge-${sev}">${sev}</span></span>
            <span class="muted">${count} events</span>
          </div>
          <div class="bar-track"><div class="bar-fill ${sevClasses[sev]}" style="width:${pct}%"></div></div>
        </div>
      `;
    })
    .join("");

  // Top Suspects
  const suspectsBody = document.getElementById("topSuspectsBody");
  if (!dash.top_suspects || dash.top_suspects.length === 0) {
    suspectsBody.innerHTML = `<tr><td colspan="4" class="muted">No events ingested yet.</td></tr>`;
  } else {
    suspectsBody.innerHTML = dash.top_suspects
      .map(
        (u) => `
        <tr class="clickable" data-filter-emp="${escapeHtml(u.employee)}">
          <td><strong>${escapeHtml(u.employee)}</strong></td>
          <td>${u.flagged_events} / ${u.total_events}</td>
          <td class="mono">${Number(u.peak_score || 0).toFixed(2)}</td>
          <td>${formatBytes(u.total_bytes)}</td>
        </tr>
      `,
      )
      .join("");
    suspectsBody.querySelectorAll("tr[data-filter-emp]").forEach((row) => {
      row.addEventListener("click", () => {
        document.getElementById("explorerSearch").value = row.dataset.filterEmp;
        document.getElementById("explorerFlaggedOnly").checked = false;
        switchView("explorer");
      });
    });
  }

  // Overview Cases List
  const ovCases = document.getElementById("overviewCasesList");
  if (!dash.cases || dash.cases.length === 0) {
    ovCases.innerHTML = `<div class="muted">No correlated attack chains yet.</div>`;
  } else {
    ovCases.innerHTML = dash.cases
      .map(
        (c) => `
        <div class="case-item" data-open-case="${escapeHtml(c.id)}">
          <div class="case-item-top">
            <span class="badge badge-${escapeHtml(c.severity)}">${escapeHtml(c.severity)}</span>
            <span class="mono muted">${escapeHtml(c.id)} • Risk ${c.risk_score}</span>
          </div>
          <div class="case-item-title">${escapeHtml(c.title)}</div>
          <div class="muted" style="font-size:12px">${c.focus_areas.length}/4 focus areas • ${c.flagged_count} flagged events</div>
        </div>
      `,
      )
      .join("");
    ovCases.querySelectorAll("[data-open-case]").forEach((el) => {
      el.addEventListener("click", () => {
        loadCaseDetail(el.dataset.openCase);
        switchView("cases");
      });
    });
  }
}

/* ---------------- Part 1: Ingestion & SHA-256 ---------------- */

async function loadEvidence() {
  state.evidence = await apiFetch("/api/evidence");
  renderEvidence();
}

function renderEvidence() {
  const { files, audit_trail } = state.evidence;
  document.getElementById("evidenceCountBadge").textContent =
    `${files.length} files`;

  const tbody = document.getElementById("evidenceTableBody");
  if (!files.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted">No evidence files uploaded yet.</td></tr>`;
  } else {
    tbody.innerHTML = files
      .map(
        (f) => `
        <tr>
          <td class="mono">${escapeHtml(f.id)}</td>
          <td><strong>${escapeHtml(f.filename)}</strong></td>
          <td>${escapeHtml(SOURCE_LABELS[f.source_type] || f.source_type)}</td>
          <td class="mono">${escapeHtml(f.file_format)}</td>
          <td>${f.record_count}</td>
          <td class="mono" style="font-size:11.5px; word-break:break-all">${escapeHtml(f.sha256)}</td>
          <td><span class="badge ${f.integrity_status === "VERIFIED" ? "badge-LOW" : "badge-CRITICAL"}">${escapeHtml(f.integrity_status)}</span></td>
        </tr>
      `,
      )
      .join("");
  }

  const auditEl = document.getElementById("auditTrailList");
  if (!audit_trail.length) {
    auditEl.innerHTML = `<div class="muted" style="font-size:12.5px">No audit trail entries yet.</div>`;
  } else {
    auditEl.innerHTML = audit_trail
      .slice(0, 15)
      .map(
        (a) => `
        <div class="audit-item">
          <div style="display:flex;justify-content:space-between;gap:8px">
            <strong>#${a.seq} ${escapeHtml(a.action)}</strong>
            <span class="muted">${escapeHtml(a.created_at)}</span>
          </div>
          <div class="mono muted" style="font-size:11px;word-break:break-all">Hash: ${escapeHtml(a.entry_hash)}</div>
        </div>
      `,
      )
      .join("");
  }
}

async function verifyIntegrity() {
  try {
    const res = await apiFetch("/api/evidence/verify", { method: "POST" });
    const box = document.getElementById("verificationSummaryBox");
    const ok = res.all_files_valid && res.audit_chain_valid;
    box.innerHTML = ok
      ? `<strong style="color:#86efac">✓ INTEGRITY VERIFIED</strong> — ${res.files.length} file(s) matched stored SHA-256 digests and cryptographic audit chain is intact (${escapeHtml(res.verified_at)}).`
      : `<strong style="color:#fca5a5">⚠ TAMPER ALERT</strong> — Mismatch detected at audit seq ${res.broken_audit_seq ?? "N/A"}.`;
    showToast(
      ok
        ? "SHA-256 & cryptographic audit chain verified!"
        : "Integrity verification detected mismatch!",
      !ok,
    );
    await refreshAll();
  } catch (err) {
    showToast(err.message, true);
  }
}

function setSelectedFiles(fileList) {
  state.selectedFiles = Array.from(fileList || []);
  const el = document.getElementById("selectedFilesList");
  el.innerHTML = state.selectedFiles
    .map(
      (f) =>
        `<div class="file-pill"><span>${escapeHtml(f.name)}</span><span class="muted">${formatBytes(f.size)}</span></div>`,
    )
    .join("");
}

async function uploadSelectedFiles(e) {
  e.preventDefault();
  if (!state.selectedFiles.length) {
    showToast("Please select or drop at least one log file first.", true);
    return;
  }
  const fd = new FormData();
  const sourceType = document.getElementById("sourceTypeSelect").value;
  if (sourceType) fd.append("source_type", sourceType);
  for (const file of state.selectedFiles) {
    fd.append("files", file, file.name);
  }

  try {
    const res = await apiFetch("/api/ingest", { method: "POST", body: fd });
    showToast(
      `Ingested ${res.ingested.length} file(s) with SHA-256 verification. Async detection running...`,
    );
    state.selectedFiles = [];
    document.getElementById("selectedFilesList").innerHTML = "";
    document.getElementById("fileInput").value = "";
    pollJob(res.job.job_id);
  } catch (err) {
    showToast(err.message, true);
  }
}

async function loadDemoLogs() {
  try {
    const res = await apiFetch("/api/ingest/sample", {
      method: "POST",
      body: "{}",
    });
    showToast(
      `Loaded ${res.ingested.length} demo log sources. Running Rule + ML + NLP workers...`,
    );
    pollJob(res.job.job_id);
  } catch (err) {
    showToast(err.message, true);
  }
}

function pollJob(jobId) {
  clearInterval(state.pollingTimer);
  const pill = document.getElementById("workerStatusPill");
  const txt = document.getElementById("workerStatusText");
  pill.classList.add("busy");
  txt.textContent = "Detection Running...";

  const check = async () => {
    try {
      const job = await apiFetch(`/api/jobs/${jobId}`);
      txt.textContent = `${job.stage} (${job.status})`;
      if (job.status === "COMPLETED" || job.status === "FAILED") {
        clearInterval(state.pollingTimer);
        pill.classList.remove("busy");
        await refreshAll();
        if (job.status === "COMPLETED") {
          showToast(
            `Detection complete: ${job.flagged_events} alerts across ${job.cases_built} correlated case(s).`,
          );
        } else {
          showToast(
            `Detection failed: ${job.error_message || "Unknown error"}`,
            true,
          );
        }
      }
    } catch {
      clearInterval(state.pollingTimer);
      pill.classList.remove("busy");
    }
  };

  check();
  state.pollingTimer = setInterval(check, 500);
}

/* ---------------- Part 3 & 4: Cases, Attack Chain & Timeline ---------------- */

function renderCaseList() {
  const cases = state.dashboard?.cases || [];
  document.getElementById("caseCountBadge").textContent = cases.length;
  const listEl = document.getElementById("caseSelectorList");

  if (!cases.length) {
    listEl.innerHTML = `<div class="muted" style="font-size:13px">No suspect cases correlated yet.</div>`;
    return;
  }

  listEl.innerHTML = cases
    .map(
      (c) => `
      <div class="case-item ${c.id === state.activeCaseId ? "active" : ""}" data-case-id="${escapeHtml(c.id)}">
        <div class="case-item-top">
          <span class="badge badge-${escapeHtml(c.severity)}">${escapeHtml(c.severity)}</span>
          <span class="mono muted">${escapeHtml(c.id)}</span>
        </div>
        <div class="case-item-title">${escapeHtml(c.title)}</div>
        <div class="muted" style="font-size:12px">Risk ${c.risk_score}/100 • ${c.focus_areas.length}/4 areas</div>
      </div>
    `,
    )
    .join("");

  listEl.querySelectorAll("[data-case-id]").forEach((el) => {
    el.addEventListener("click", () => loadCaseDetail(el.dataset.caseId));
  });
}

async function loadCaseDetail(caseId) {
  state.activeCaseId = caseId;
  renderCaseList();
  state.activeCase = await apiFetch(`/api/cases/${encodeURIComponent(caseId)}`);
  renderCaseDetail();
}

function renderCaseDetail() {
  const c = state.activeCase;
  const emptyEl = document.getElementById("caseDetailEmpty");
  const contentEl = document.getElementById("caseDetailContent");
  const exportButtons = [
    "previewReportBtn",
    "exportJsonBtn",
    "exportMdBtn",
    "exportPdfBtn",
  ];

  if (!c) {
    emptyEl.classList.remove("hidden");
    contentEl.classList.add("hidden");
    exportButtons.forEach(
      (id) => (document.getElementById(id).disabled = true),
    );
    return;
  }

  emptyEl.classList.add("hidden");
  contentEl.classList.remove("hidden");
  exportButtons.forEach((id) => (document.getElementById(id).disabled = false));

  const sevEl = document.getElementById("activeCaseSeverity");
  sevEl.textContent = c.severity;
  sevEl.className = `badge badge-${c.severity}`;
  document.getElementById("activeCaseId").textContent = c.id;
  document.getElementById("activeCaseTitle").textContent = c.title;
  document.getElementById("activeCaseRisk").textContent = c.risk_score;
  document.getElementById("activeCaseSummary").textContent = c.summary;
  document.getElementById("activeCaseWindow").textContent =
    `${c.first_seen} → ${c.last_seen}`;

  const ent = c.entities || {};
  const pills = [
    ...(ent.employees || []).map((v) => `👤 ${v}`),
    ...(ent.ips || []).map((v) => `🌐 ${v}`),
    ...(ent.devices || []).map((v) => `💻 ${v}`),
    ...(ent.confidential_sales_assets || []).map((v) => `📄 ${v}`),
    ...(ent.external_domains || []).map((v) => `↗ ${v}`),
  ];
  document.getElementById("activeCaseEntities").innerHTML = pills
    .map((p) => `<span class="entity-pill">${escapeHtml(p)}</span>`)
    .join("");

  // Attack Chain
  const chainEl = document.getElementById("attackChainFlow");
  chainEl.innerHTML = (c.attack_chain || [])
    .map(
      (link) => `
      <div class="chain-node" data-inspect-event="${escapeHtml(link.event_id)}">
        <div class="chain-node-head">
          <span>Step #${link.step}</span>
          <span class="badge badge-${escapeHtml(link.severity)}">${escapeHtml(link.severity)}</span>
        </div>
        <div class="chain-node-stage">${escapeHtml(link.stage)}</div>
        <div style="font-size:13px;font-weight:600">${escapeHtml(link.action)}</div>
        <div class="muted" style="font-size:12px">${escapeHtml(link.asset_name || link.external_domain || link.src_ip || "-")}</div>
        <div class="mono muted" style="font-size:11px;margin-top:4px">${escapeHtml(link.timestamp)}</div>
      </div>
    `,
    )
    .join("");

  // Suspect Timeline
  renderSuspectTimeline();
}

function renderSuspectTimeline() {
  const c = state.activeCase;
  if (!c) return;
  const flaggedOnly = document.getElementById("timelineFlaggedOnly").checked;
  const events = (c.timeline_events || []).filter((e) =>
    flaggedOnly ? e.is_flagged : true,
  );
  const tlEl = document.getElementById("suspectTimeline");

  if (!events.length) {
    tlEl.innerHTML = `<div class="muted">No events match this filter.</div>`;
    return;
  }

  tlEl.innerHTML = events
    .map((ev) => {
      const target =
        ev.asset_name ||
        ev.external_domain ||
        ev.email_subject ||
        ev.url_or_path ||
        ev.src_ip ||
        "-";
      const reasons = [
        ...(ev.rule_triggers || []),
        ...(ev.ml_reasons || []),
        ...(ev.nlp_reasons || []),
      ];
      return `
        <div class="timeline-item ${ev.is_flagged ? "flagged" : ""}" data-inspect-event="${escapeHtml(ev.id)}">
          <div style="display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap">
            <div>
              <span class="badge badge-${escapeHtml(ev.severity)}">${escapeHtml(ev.severity)} (${Number(ev.composite_score).toFixed(2)})</span>
              <strong style="margin-left:6px">${escapeHtml(SOURCE_LABELS[ev.source_type] || ev.source_type)}</strong>
              <span class="muted">• ${escapeHtml(ev.action)}</span>
            </div>
            <span class="mono muted" style="font-size:12px">${escapeHtml(ev.timestamp)}</span>
          </div>
          <div style="font-size:13px;margin-top:4px">
            User: <strong>${escapeHtml(ev.employee)}</strong> | Target: <span class="mono">${escapeHtml(target)}</span>
          </div>
          ${reasons.length ? `<div class="muted" style="font-size:12px;margin-top:4px">${escapeHtml(reasons.join(" • "))}</div>` : ""}
        </div>
      `;
    })
    .join("");

  document.querySelectorAll("[data-inspect-event]").forEach((el) => {
    el.addEventListener("click", () => {
      const ev = (c.timeline_events || []).find(
        (x) => x.id === el.dataset.inspectEvent,
      );
      if (ev) openEventModal(ev);
    });
  });
}

/* ---------------- Part 4: Evidence Explorer & Modals ---------------- */

async function loadExplorer() {
  const params = new URLSearchParams();
  const search = document.getElementById("explorerSearch").value.trim();
  const source = document.getElementById("explorerSource").value;
  const severity = document.getElementById("explorerSeverity").value;
  const flaggedOnly = document.getElementById("explorerFlaggedOnly").checked;

  if (search) params.set("search", search);
  if (source !== "all") params.set("source_type", source);
  if (severity !== "all") params.set("severity", severity);
  if (flaggedOnly) params.set("flagged_only", "true");

  const data = await apiFetch(`/api/events?${params.toString()}`);
  state.explorerEvents = data.events || [];
  document.getElementById("explorerCountInfo").textContent =
    `Showing ${state.explorerEvents.length} of ${data.total} matching events`;

  const tbody = document.getElementById("explorerTableBody");
  if (!state.explorerEvents.length) {
    tbody.innerHTML = `<tr><td colspan="9" class="muted">No normalized events found.</td></tr>`;
    return;
  }

  tbody.innerHTML = state.explorerEvents
    .map((ev) => {
      const target =
        ev.asset_name ||
        ev.external_domain ||
        ev.email_subject ||
        ev.url_or_path ||
        ev.src_ip ||
        "-";
      return `
        <tr class="clickable" data-explorer-id="${escapeHtml(ev.id)}">
          <td class="mono" style="font-size:12px">${escapeHtml(ev.timestamp)}</td>
          <td>${escapeHtml(SOURCE_LABELS[ev.source_type] || ev.source_type)}</td>
          <td><strong>${escapeHtml(ev.employee)}</strong></td>
          <td>
            <div class="mono" style="font-size:12px">${escapeHtml(ev.action)}</div>
            <div class="muted" style="font-size:12px">${escapeHtml(target)}</div>
          </td>
          <td class="mono">${Number(ev.rule_score).toFixed(2)}</td>
          <td class="mono">${Number(ev.ml_score).toFixed(2)}</td>
          <td class="mono">${Number(ev.nlp_score).toFixed(2)}</td>
          <td class="mono"><strong>${Number(ev.composite_score).toFixed(2)}</strong></td>
          <td><span class="badge badge-${escapeHtml(ev.severity)}">${escapeHtml(ev.severity)}</span></td>
        </tr>
      `;
    })
    .join("");

  tbody.querySelectorAll("tr[data-explorer-id]").forEach((row) => {
    row.addEventListener("click", () => {
      const ev = state.explorerEvents.find(
        (x) => x.id === row.dataset.explorerId,
      );
      if (ev) openEventModal(ev);
    });
  });
}

function openEventModal(ev) {
  const modal = document.getElementById("eventModal");
  const sevEl = document.getElementById("modalSeverity");
  sevEl.textContent = `${ev.severity} (${Number(ev.composite_score).toFixed(2)})`;
  sevEl.className = `badge badge-${ev.severity}`;
  document.getElementById("modalTitle").textContent =
    `${ev.employee} — ${ev.action}`;

  const rules =
    (ev.rule_triggers || []).map((r) => `<li>${escapeHtml(r)}</li>`).join("") ||
    "<li class='muted'>None</li>";
  const ml =
    (ev.ml_reasons || []).map((r) => `<li>${escapeHtml(r)}</li>`).join("") ||
    "<li class='muted'>Within baseline</li>";
  const nlp =
    (ev.nlp_reasons || []).map((r) => `<li>${escapeHtml(r)}</li>`).join("") ||
    "<li class='muted'>No suspicious text markers</li>";

  document.getElementById("modalBody").innerHTML = `
    <div class="grid-two">
      <div>
        <div class="sub-heading">Normalized Entities</div>
        <div style="font-size:13px">
          <div><strong>Timestamp:</strong> <span class="mono">${escapeHtml(ev.timestamp)}</span></div>
          <div><strong>Source:</strong> ${escapeHtml(SOURCE_LABELS[ev.source_type] || ev.source_type)}</div>
          <div><strong>Employee:</strong> ${escapeHtml(ev.employee)}</div>
          <div><strong>Source IP:</strong> <span class="mono">${escapeHtml(ev.src_ip || "-")}</span></div>
          <div><strong>Device:</strong> <span class="mono">${escapeHtml(ev.device_id || "-")}</span></div>
          <div><strong>Asset:</strong> ${escapeHtml(ev.asset_name || "-")} (${escapeHtml(ev.asset_classification)})</div>
          <div><strong>External Domain:</strong> ${escapeHtml(ev.external_domain || "-")}</div>
          <div><strong>Bytes Transferred:</strong> ${formatBytes(ev.bytes_transferred)}</div>
        </div>
      </div>
      <div>
        <div class="sub-heading">Detection Engine Scores</div>
        <div style="font-size:13px">
          <div><strong>Rule Score:</strong> ${ev.rule_score}<ul>${rules}</ul></div>
          <div><strong>ML Behavioral Score:</strong> ${ev.ml_score}<ul>${ml}</ul></div>
          <div><strong>NLP Phishing/Leak Score:</strong> ${ev.nlp_score}<ul>${nlp}</ul></div>
        </div>
      </div>
    </div>
    ${ev.email_subject ? `<div><div class="sub-heading">Email Content</div><div class="verify-box"><strong>${escapeHtml(ev.email_subject)}</strong><p style="margin:6px 0 0">${escapeHtml(ev.email_body)}</p></div></div>` : ""}
    <div>
      <div class="sub-heading">Raw Log Record</div>
      <pre class="code-pre">${escapeHtml(JSON.stringify(ev.raw || {}, null, 2))}</pre>
    </div>
  `;
  modal.classList.remove("hidden");
}

function triggerCaseDownload(format) {
  if (!state.activeCaseId) return;
  window.location.href = `/api/cases/${encodeURIComponent(state.activeCaseId)}/export?format=${format}`;
}

async function previewCaseReport() {
  if (!state.activeCaseId) return;
  try {
    const md = await apiFetch(
      `/api/cases/${encodeURIComponent(state.activeCaseId)}/export?format=md`,
    );
    document.getElementById("reportModalTitle").textContent =
      `${state.activeCaseId} — Case Report Preview (Markdown)`;
    document.getElementById("reportPreviewContent").textContent = md;
    document.getElementById("reportModal").classList.remove("hidden");
  } catch (err) {
    showToast(err.message, true);
  }
}

/* ---------------- Event Listeners ---------------- */

function bindEvents() {
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });
  document.querySelectorAll("[data-jump]").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.jump));
  });

  // KPI click shortcuts
  document.querySelectorAll(".kpi-card[data-kpi-action]").forEach((card) => {
    card.addEventListener("click", () => {
      const act = card.dataset.kpiAction;
      if (act === "cases") {
        switchView("cases");
        return;
      }
      if (act === "flagged") {
        document.getElementById("explorerSource").value = "all";
        document.getElementById("explorerFlaggedOnly").checked = true;
      } else {
        document.getElementById("explorerSource").value = act;
        document.getElementById("explorerFlaggedOnly").checked = true;
      }
      switchView("explorer");
    });
  });

  // Mobile sidebar
  document.getElementById("menuToggleBtn").addEventListener("click", () => {
    document.getElementById("sidebar").classList.add("open");
  });
  document.getElementById("closeSidebarBtn").addEventListener("click", () => {
    document.getElementById("sidebar").classList.remove("open");
  });

  // Actions
  document
    .getElementById("loadSampleBtn")
    .addEventListener("click", loadDemoLogs);
  document
    .getElementById("mobileDemoBtn")
    .addEventListener("click", loadDemoLogs);
  document
    .getElementById("ingestSampleInlineBtn")
    .addEventListener("click", loadDemoLogs);
  document
    .getElementById("verifyIntegrityBtn")
    .addEventListener("click", verifyIntegrity);
  document
    .getElementById("verifyChainInlineBtn")
    .addEventListener("click", verifyIntegrity);

  document.getElementById("resetDbBtn").addEventListener("click", async () => {
    await apiFetch("/api/reset", { method: "POST" });
    showToast("Investigation workspace reset.");
    await refreshAll();
  });

  // Drag & drop upload
  const dropZone = document.getElementById("dropZone");
  const fileInput = document.getElementById("fileInput");
  dropZone.addEventListener("click", () => fileInput.click());
  dropZone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropZone.classList.add("dragover");
  });
  dropZone.addEventListener("dragleave", () =>
    dropZone.classList.remove("dragover"),
  );
  dropZone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropZone.classList.remove("dragover");
    setSelectedFiles(e.dataTransfer.files);
  });
  fileInput.addEventListener("change", (e) => setSelectedFiles(e.target.files));
  document
    .getElementById("uploadForm")
    .addEventListener("submit", uploadSelectedFiles);

  // Timeline & Explorer filters
  document
    .getElementById("timelineFlaggedOnly")
    .addEventListener("change", renderSuspectTimeline);
  [
    "explorerSearch",
    "explorerSource",
    "explorerSeverity",
    "explorerFlaggedOnly",
  ].forEach((id) => {
    const evType = id === "explorerSearch" ? "input" : "change";
    document.getElementById(id).addEventListener(evType, loadExplorer);
  });

  // Case Exports
  document
    .getElementById("previewReportBtn")
    .addEventListener("click", previewCaseReport);
  document
    .getElementById("exportJsonBtn")
    .addEventListener("click", () => triggerCaseDownload("json"));
  document
    .getElementById("exportMdBtn")
    .addEventListener("click", () => triggerCaseDownload("md"));
  document
    .getElementById("exportPdfBtn")
    .addEventListener("click", () => triggerCaseDownload("pdf"));

  // Modals
  document.getElementById("closeEventModal").addEventListener("click", () => {
    document.getElementById("eventModal").classList.add("hidden");
  });
  document
    .getElementById("eventModalBackdrop")
    .addEventListener("click", () => {
      document.getElementById("eventModal").classList.add("hidden");
    });
  document.getElementById("closeReportModal").addEventListener("click", () => {
    document.getElementById("reportModal").classList.add("hidden");
  });
  document
    .getElementById("reportModalBackdrop")
    .addEventListener("click", () => {
      document.getElementById("reportModal").classList.add("hidden");
    });
}

document.addEventListener("DOMContentLoaded", () => {
  bindEvents();
  refreshAll();
});
