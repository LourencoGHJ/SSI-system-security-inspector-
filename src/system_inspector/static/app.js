const POLL_INTERVAL_MS = 3000;

const elements = {
  connection: document.getElementById("connectionStatus"),
  scanButton: document.getElementById("scanButton"),
  scanButtonText: document.getElementById("scanButtonText"),
  statusPill: document.getElementById("scanStatusPill"),
  scanHeadline: document.getElementById("scanHeadline"),
  scanDescription: document.getElementById("scanDescription"),
  lastScan: document.getElementById("lastScan"),
  scanDuration: document.getElementById("scanDuration"),
  nextScan: document.getElementById("nextScan"),
  errorBanner: document.getElementById("errorBanner"),
  loadingState: document.getElementById("loadingState"),
  dashboardContent: document.getElementById("dashboardContent"),
};

let currentVersion = -1;
let polling = false;

function setText(id, value) {
  document.getElementById(id).textContent =
    value === null || value === undefined || value === "" ? "—" : String(value);
}

function formatDate(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString("pt-PT", { dateStyle: "medium", timeStyle: "medium" });
}

function formatDuration(value) {
  if (value === null || value === undefined) return "—";
  if (value < 1000) return `${Math.round(value)} ms`;
  return `${(value / 1000).toFixed(1)} s`;
}

function addCell(row, value, className = "") {
  const cell = document.createElement("td");
  cell.textContent = value === null || value === undefined ? "—" : String(value);
  if (className) cell.className = className;
  row.appendChild(cell);
  return cell;
}

function addEmptyRow(body, message, columns) {
  const row = document.createElement("tr");
  const cell = document.createElement("td");
  cell.colSpan = columns;
  cell.className = "empty-cell";
  cell.textContent = message;
  row.appendChild(cell);
  body.replaceChildren(row);
}

function renderScanState(state) {
  const status = state.scan_status || "starting";
  const labels = {
    ready: ["Atualizado", "Inspeção concluída", "O último relatório foi recolhido com sucesso.", "status-ready"],
    running: ["A analisar", "Inspeção em curso", "A recolher dados do sistema. O relatório anterior mantém-se disponível.", "status-running"],
    error: ["Erro", "A inspeção falhou", "O último relatório válido foi preservado.", "status-error"],
    starting: ["A iniciar", "A preparar a inspeção", "A primeira recolha será iniciada automaticamente.", "status-pending"],
  };
  const [pill, headline, description, className] = labels[status] || labels.starting;

  elements.statusPill.textContent = pill;
  elements.statusPill.className = `status-pill ${className}`;
  elements.scanHeadline.textContent = headline;
  elements.scanDescription.textContent = description;
  elements.lastScan.textContent = formatDate(state.last_success_at);
  elements.scanDuration.textContent = formatDuration(state.scan_duration_ms);
  elements.nextScan.textContent = formatDate(state.next_scan_at);
  elements.scanButton.disabled = status === "running";
  elements.scanButtonText.textContent = status === "running" ? "A analisar…" : "Run scan";

  if (status === "error" && state.last_error) {
    elements.errorBanner.textContent = `A última recolha falhou: ${state.last_error}`;
    elements.errorBanner.hidden = false;
  } else {
    elements.errorBanner.hidden = true;
    elements.errorBanner.textContent = "";
  }

  elements.loadingState.hidden = Boolean(state.scan_version);
  elements.dashboardContent.hidden = !state.scan_version;
}

function renderSummary(summary) {
  setText("metricFindings", summary.findings_total);
  setText("metricFindingsNote", "Findings das regras de deteção SSI");
  setText("metricPorts", summary.listening_ports_total);
  setText("metricWildcardNote", `${summary.wildcard_listeners || 0} bindings wildcard`);
  setText("metricProcesses", summary.processes_total);
  setText("metricServices", summary.services_total);
  setText("metricServicesNote", `${summary.services_running || 0} em execução`);
  setText("listenerCount", summary.listening_ports_total);
  setText("serviceCount", summary.services_total);

  const version = Number(currentVersion);
  setText("scanVersion", `Scan #${version}`);

  const severity = summary.findings_by_severity || {};
  const container = document.getElementById("severitySummary");
  container.replaceChildren();
  const levels = ["critical", "high", "medium", "low"];
  for (const level of levels) {
    const count = Number(severity[level] || 0);
    if (!count) continue;
    const chip = document.createElement("span");
    chip.className = `severity-chip severity-${level}`;
    chip.textContent = `${level}: ${count}`;
    container.appendChild(chip);
  }
  if (!container.childElementCount) {
    const chip = document.createElement("span");
    chip.className = "severity-chip";
    chip.textContent = "0 findings";
    container.appendChild(chip);
  }

  renderPermissionSummary("dir", summary.directory_acl || {});
  renderPermissionSummary("file", summary.file_acl || {});
}

function renderPermissionSummary(prefix, summary) {
  setText(prefix === "dir" ? "dirTotal" : "fileTotal", summary.total || 0);
  setText(
    prefix === "dir" ? "dirPotential" : "filePotential",
    summary.potential_write_aces || 0,
  );
  setText(
    prefix === "dir" ? "dirUnresolved" : "fileUnresolved",
    summary.inconclusive || 0,
  );
}

function renderFindings(findings) {
  const body = document.getElementById("findingsTable");
  body.replaceChildren();
  if (!Array.isArray(findings) || findings.length === 0) {
    addEmptyRow(body, "Não foram registadas descobertas pelas regras atualmente implementadas.", 5);
    return;
  }

  for (const finding of findings) {
    const row = document.createElement("tr");
    addCell(row, finding.rule_id, "rule-id");

    const severityCell = document.createElement("td");
    const severity = document.createElement("span");
    const level = String(finding.severity || "unknown").toLowerCase();
    severity.className = `severity-label severity-${level}`;
    severity.textContent = level;
    severityCell.appendChild(severity);
    row.appendChild(severityCell);

    addCell(row, finding.title || "Untitled finding");
    const evidence = finding.evidence || {};
    const evidenceText = Object.entries(evidence)
      .filter(([key, value]) => value !== null && value !== undefined && key !== "exploitability_confirmed")
      .map(([key, value]) => `${key}: ${Array.isArray(value) ? value.join(", ") : value}`)
      .join(" · ");
    addCell(row, evidenceText || finding.description || "No evidence details.", "evidence-text");
    addCell(row, finding.recommendation || "Review the evidence.", "recommendation-text");
    body.appendChild(row);
  }
}

function renderListeners(listeners) {
  const body = document.getElementById("listenersTable");
  body.replaceChildren();
  if (!Array.isArray(listeners) || listeners.length === 0) {
    addEmptyRow(body, "Não foram encontradas portas TCP em escuta.", 4);
    return;
  }

  for (const listener of listeners.slice(0, 100)) {
    const row = document.createElement("tr");
    addCell(row, listener.address);
    addCell(row, listener.port);
    addCell(row, listener.process_name || "Unknown");
    addCell(row, listener.pid);
    body.appendChild(row);
  }
}

function renderServices(services) {
  const body = document.getElementById("servicesTable");
  body.replaceChildren();
  if (!Array.isArray(services) || services.length === 0) {
    addEmptyRow(body, "Não foram recolhidos serviços Windows nesta plataforma.", 4);
    return;
  }

  for (const service of services.slice(0, 100)) {
    const row = document.createElement("tr");
    addCell(row, service.name || service.display_name);
    addCell(row, service.status);
    addCell(row, service.start_type);
    addCell(row, service.pid);
    body.appendChild(row);
  }
}

function renderProcesses(processes) {
  const body = document.getElementById("processesTable");
  body.replaceChildren();
  setText("processCount", Array.isArray(processes) ? processes.length : 0);
  if (!Array.isArray(processes) || processes.length === 0) {
    addEmptyRow(body, "Não foram recolhidos processos nesta inspeção.", 3);
    return;
  }
  for (const process of processes.slice(0, 100)) {
    const row = document.createElement("tr");
    addCell(row, process.pid);
    addCell(row, process.name || "Unknown");
    addCell(row, process.username || "Unknown");
    body.appendChild(row);
  }
}

function renderAclChecks(directories, files) {
  const body = document.getElementById("aclTable");
  body.replaceChildren();
  const checks = [];
  for (const item of Array.isArray(directories) ? directories : []) {
    checks.push({ ...item, object_type: "Directory", object_path: item.directory });
  }
  for (const item of Array.isArray(files) ? files : []) {
    checks.push({ ...item, object_type: "File", object_path: item.executable_path });
  }
  if (checks.length === 0) {
    addEmptyRow(body, "Não existem resultados ACL nesta plataforma.", 7);
    return;
  }

  for (const item of checks.slice(0, 100)) {
    const analysis = item.analysis || {};
    const row = document.createElement("tr");
    addCell(row, item.object_path || item.object_type);
    addCell(row, item.service_name || "Unknown");
    addCell(row, item.status || "inconclusive");
    addCell(row, analysis.assessment || analysis.reason || item.reason || "Not assessed");
    addCell(row, Array.isArray(analysis.potential_write_aces) ? analysis.potential_write_aces.length : 0);
    addCell(row, Array.isArray(analysis.privileged_write_aces) ? analysis.privileged_write_aces.length : 0);
    addCell(row, Array.isArray(analysis.deny_write_aces) ? analysis.deny_write_aces.length : 0);
    body.appendChild(row);
  }
}

function renderSystem(system, generatedAt) {
  setText("systemHostname", system.hostname);
  setText("systemOS", system.operating_system);
  setText("systemRelease", system.os_release);
  setText("systemArchitecture", system.architecture);
  setText("systemPython", system.python_version);
  setText("systemGenerated", formatDate(generatedAt));
}

function renderReport(report) {
  renderSummary(window.ssiSummary || {});
  renderFindings(report.security_findings || []);
  renderListeners(report.listening_ports || []);
  renderServices(report.services || []);
  renderProcesses(report.processes || []);
  renderAclChecks(
    report.service_directory_permissions || [],
    report.service_file_permissions || [],
  );
  renderSystem(report.system || {}, report.generated_at);
}

async function fetchJSON(url, options = {}) {
  const response = await fetch(url, { cache: "no-store", ...options });
  let payload;
  try {
    payload = await response.json();
  } catch {
    throw new Error(`Resposta inválida do servidor (${response.status}).`);
  }
  if (!response.ok) {
    throw new Error(payload.error || `HTTP ${response.status}`);
  }
  return payload;
}

async function refreshDashboard() {
  if (polling) return;
  polling = true;
  try {
    const state = await fetchJSON("/api/state");
    elements.connection.classList.remove("offline");
    elements.connection.replaceChildren();
    const pulse = document.createElement("span");
    pulse.className = "pulse";
    elements.connection.append(pulse, document.createTextNode(" Ligação local ativa"));
    renderScanState(state);

    if (state.scan_version > 0 && state.scan_version !== currentVersion) {
      const report = await fetchJSON("/api/report");
      currentVersion = state.scan_version;
      window.ssiSummary = state.summary || {};
      renderReport(report);
    } else if (state.scan_version > 0) {
      window.ssiSummary = state.summary || {};
      renderSummary(window.ssiSummary);
    }
  } catch (error) {
    elements.connection.classList.add("offline");
    elements.connection.textContent = "Sem ligação ao servidor";
    elements.errorBanner.textContent = error.message;
    elements.errorBanner.hidden = false;
  } finally {
    polling = false;
  }
}

async function requestScan() {
  elements.scanButton.disabled = true;
  elements.scanButtonText.textContent = "A pedir…";
  try {
    await fetchJSON("/api/scan", { method: "POST" });
    await refreshDashboard();
  } catch (error) {
    elements.errorBanner.textContent = error.message;
    elements.errorBanner.hidden = false;
    elements.scanButton.disabled = false;
  }
}

elements.scanButton.addEventListener("click", requestScan);
refreshDashboard();
window.setInterval(refreshDashboard, POLL_INTERVAL_MS);
