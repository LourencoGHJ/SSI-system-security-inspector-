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
  loadingHeadline: document.getElementById("loadingHeadline"),
  loadingDescription: document.getElementById("loadingDescription"),
  loadingSpinner: document.getElementById("loadingSpinner"),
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
    ready: ["Concluída", "Inspeção concluída", "O último relatório foi recolhido com sucesso.", "status-ready"],
    queued: ["Na fila", "Inspeção solicitada", "A inspeção começa assim que o worker estiver disponível.", "status-pending"],
    running: ["Em curso", "Inspeção em execução", "A recolher dados. O último relatório válido continua disponível.", "status-running"],
    error: ["Erro", "Falha na inspeção", "O último relatório válido foi preservado.", "status-error"],
    starting: ["Inicialização", "A aguardar a primeira inspeção", "A recolha será iniciada automaticamente.", "status-pending"],
  };
  const [pill, headline, description, className] = labels[status] || labels.starting;

  elements.statusPill.textContent = pill;
  elements.statusPill.className = `status-pill ${className}`;
  elements.scanHeadline.textContent = headline;
  const collection = (state.summary || {}).collection || {};
  const errors = Number(collection.errors || 0);
  const skipped = Number(collection.skipped || 0);
  const partial = Number(collection.partial || 0);
  if (status === "ready" && errors + skipped + partial > 0) {
    elements.scanDescription.textContent =
      `Recolha incompleta: ${partial} inventário(s) parcial(is), ${errors} fonte(s) em erro e ${skipped} ignorada(s). Consulta o estado das fontes.`;
  } else {
    elements.scanDescription.textContent = description;
  }
  elements.lastScan.textContent = formatDate(state.last_success_at);
  elements.scanDuration.textContent = formatDuration(state.scan_duration_ms);
  elements.nextScan.textContent = formatDate(state.next_scan_at);
  const scanBusy = status === "queued" || status === "running";
  elements.scanButton.disabled = scanBusy;
  elements.scanButtonText.textContent = scanBusy
    ? (status === "queued" ? "Na fila…" : "A analisar…")
    : "Nova inspeção";

  if (status === "error" && state.last_error) {
    elements.errorBanner.textContent = `A última recolha falhou: ${state.last_error}`;
    elements.errorBanner.hidden = false;
  } else {
    elements.errorBanner.hidden = true;
    elements.errorBanner.textContent = "";
  }

  const hasSuccessfulReport = Number(state.scan_version || 0) > 0;
  elements.loadingState.hidden = hasSuccessfulReport;
  elements.dashboardContent.hidden = !hasSuccessfulReport;

  if (!hasSuccessfulReport) {
    const loadingMessages = {
      starting: [
        "A preparar inspeção local",
        "A iniciar uma recolha nova neste computador. Nenhum relatório guardado será reutilizado.",
      ],
      queued: [
        "Inspeção local na fila",
        "A recolha começa assim que o worker estiver disponível.",
      ],
      running: [
        "A recolher dados deste computador",
        "A consultar os processos, sockets e controlos suportados neste sistema operativo.",
      ],
      error: [
        "A primeira inspeção não foi concluída",
        "Não existe um relatório anterior a apresentar. Corrige a causa indicada e seleciona Nova inspeção para repetir a recolha.",
      ],
    };
    const [loadingTitle, loadingText] = loadingMessages[status] || loadingMessages.starting;
    elements.loadingHeadline.textContent = loadingTitle;
    elements.loadingDescription.textContent = loadingText;
    elements.loadingSpinner.hidden = status === "error";
  }
}

function renderSummary(summary) {
  setText("metricFindings", summary.findings_total);
  setText("metricFindingsNote", "Deteções pelas regras SSI");
  setText("metricPorts", summary.listening_ports_total);
  setText("metricWildcardNote", `${summary.wildcard_listeners || 0} endereços wildcard`);
  setText("metricUdp", summary.udp_endpoints_total || 0);
  setText("metricUdpNote", `${summary.wildcard_udp_endpoints || 0} associados a wildcard`);
  setText("metricUdpWildcard", summary.wildcard_udp_endpoints || 0);
  setText("metricFirewallProfiles", `${summary.firewall_profiles_enabled || 0}/${summary.firewall_profiles_total || 0}`);
  setText("metricFirewallNote", (summary.active_network_categories || []).join(", ") || "Perfil de rede não identificado");
  setText("metricFirewallRules", summary.inbound_allow_rules_total || 0);
  setText("metricFirewallRulesNote", "Regras Allow de entrada ativas");
  setText("metricProcesses", summary.processes_total);
  setText("metricServices", summary.services_total);
  setText("metricServicesNote", `${summary.services_running || 0} em execução`);
  setText("listenerCount", summary.listening_ports_total);
  setText("serviceCount", summary.services_total);

  const version = Number(currentVersion);
  setText("scanVersion", `Inspeção #${version}`);

  const severity = summary.findings_by_severity || {};
  const container = document.getElementById("severitySummary");
  container.replaceChildren();
  const levels = ["critical", "high", "medium", "low"];
  for (const level of levels) {
    const count = Number(severity[level] || 0);
    if (!count) continue;
    const chip = document.createElement("span");
    chip.className = `severity-chip severity-${level}`;
    const names = { critical: "Crítico", high: "Alto", medium: "Médio", low: "Baixo" };
    chip.textContent = `${names[level] || level}: ${count}`;
    container.appendChild(chip);
  }
  if (!container.childElementCount) {
    const chip = document.createElement("span");
    chip.className = "severity-chip";
    chip.textContent = "0 deteções";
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

function renderCollectionStatus(statuses, summary) {
  const body = document.getElementById("collectionStatusTable");
  body.replaceChildren();
  const entries = Object.entries(statuses || {});
  if (!entries.length) {
    addEmptyRow(body, "O relatório não contém estado por fonte.", 3);
    setText("collectionSummary", "Estado indisponível");
    return;
  }

  const componentNames = {
    system: "Informação do sistema",
    processes: "Processos",
    listening_ports: "Portas TCP",
    services: "Serviços Windows",
    service_directory_permissions: "ACL das pastas",
    service_file_permissions: "ACL dos executáveis",
    ssi_001_detection: "Deteção SSI-001",
    ssi_002_detection: "Deteção SSI-002",
    service_path_assessments: "Avaliação de caminhos SSI-002",
  };
  const stateNames = {
    success: "Concluído",
    error: "Erro",
    skipped: "Ignorado",
    unsupported: "Não suportado",
    unsupported: "Não suportado",
  };
  const errorStates = new Set(["error", "skipped"]);
  for (const [name, result] of entries) {
    const row = document.createElement("tr");
    const status = String(result?.status || "unknown").toLowerCase();
    addCell(row, componentNames[name] || name);
    const stateLabel = result?.partial === true ? "Parcial" : stateNames[status] || status;
    addCell(row, stateLabel);
    const detail = result?.message || result?.reason ||
      (errorStates.has(status) ? result?.error_type || "Verificar recolha." : "—");
    addCell(row, detail || "—");
    body.appendChild(row);
  }

  const totals = summary || {};
  setText(
    "collectionSummary",
    `${totals.successful || 0} completas · ${totals.partial || 0} parciais · ${totals.errors || 0} erros · ${totals.skipped || 0} ignoradas · ${totals.unsupported || 0} não suportadas`,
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
    const severityNames = { critical: "Crítico", high: "Alto", medium: "Médio", low: "Baixo" };
    severity.textContent = severityNames[level] || level;
    severityCell.appendChild(severity);
    row.appendChild(severityCell);

    const titles = {
      "SSI-001": "Serviço à escuta em todas as interfaces",
      "SSI-002": "Caminho do executável do serviço com aspas inválidas",
    };
    addCell(row, titles[finding.rule_id] || finding.title || "Deteção sem título");
    const evidence = finding.evidence || {};
    const evidenceNames = {
      addresses: "Endereços", port: "Porta", pid: "PID",
      process_name: "Processo", service_name: "Serviço",
      display_name: "Nome apresentado", binary_path: "Caminho binário",
      executable_path: "Executável", quoting_status: "Estado das aspas",
      username: "Conta", start_type: "Tipo de arranque", status: "Estado",
      path_assessment_status: "Avaliação do caminho",
      candidate_paths_count: "Candidatos analisados",
      path_assessment_reason: "Resultado da avaliação",
    };
    const evidenceText = Object.entries(evidence)
      .filter(([key, value]) => value !== null && value !== undefined && key !== "exploitability_confirmed")
      .map(([key, value]) => `${evidenceNames[key] || key}: ${Array.isArray(value) ? value.join(", ") : value}`)
      .join(" · ");
    addCell(row, evidenceText || finding.description || "Sem detalhes de evidência.", "evidence-text");
    const recommendations = {
      "SSI-001": "Confirmar se o serviço necessita de aceitar ligações em todas as interfaces e validar a exposição na configuração de rede e firewall.",
      "SSI-002": "Verificar o caminho do executável e corrigir as aspas; rever também as permissões da pasta e do ficheiro.",
    };
    addCell(row, recommendations[finding.rule_id] || finding.recommendation || "Rever a evidência recolhida.", "recommendation-text");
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
    addCell(row, listener.process_name || "Desconhecido");
    addCell(row, listener.pid);
    body.appendChild(row);
  }
}


function renderUdpEndpoints(endpoints) {
  const body = document.getElementById("udpEndpointsTable");
  body.replaceChildren();
  if (!Array.isArray(endpoints) || endpoints.length === 0) {
    addEmptyRow(body, "Não foram recolhidos endpoints UDP.", 4);
    return;
  }

  for (const endpoint of endpoints.slice(0, 100)) {
    const row = document.createElement("tr");
    addCell(row, endpoint.address);
    addCell(row, endpoint.port);
    addCell(row, endpoint.process_name || "Desconhecido");
    addCell(row, endpoint.pid);
    body.appendChild(row);
  }
}

function displayList(value) {
  if (Array.isArray(value)) return value.join(", ") || "—";
  return value === null || value === undefined || value === "" ? "—" : String(value);
}

function renderFirewallSnapshot(firewall, collectionStatus) {
  const snapshot = firewall && typeof firewall === "object" ? firewall : {};
  const status = collectionStatus && collectionStatus.firewall
    ? collectionStatus.firewall
    : {};
  const profiles = Array.isArray(snapshot.profiles) ? snapshot.profiles : [];
  const networkProfiles = Array.isArray(snapshot.network_profiles)
    ? snapshot.network_profiles
    : [];
  const rules = Array.isArray(snapshot.inbound_allow_rules)
    ? snapshot.inbound_allow_rules
    : [];

  setText(
    "firewallEvidenceStatus",
    status.status === "success"
      ? `${profiles.length} perfis; ${rules.length} regras Allow de entrada`
      : displayStatus(status.status || "unavailable"),
  );

  const profileBody = document.getElementById("firewallProfilesTable");
  profileBody.replaceChildren();
  if (!profiles.length) {
    addEmptyRow(profileBody, "Perfis da Firewall não disponíveis.", 4);
  } else {
    for (const profile of profiles) {
      const row = document.createElement("tr");
      addCell(row, profile.name);
      addCell(row, displayStatus(profile.enabled === true ? "enabled" : "disabled"));
      addCell(row, displayStatus(profile.default_inbound_action));
      addCell(row, displayStatus(profile.default_outbound_action));
      profileBody.appendChild(row);
    }
  }

  const networkBody = document.getElementById("networkProfilesTable");
  networkBody.replaceChildren();
  if (!networkProfiles.length) {
    addEmptyRow(networkBody, "Não foram identificados perfis de rede ativos.", 4);
  } else {
    for (const profile of networkProfiles) {
      const row = document.createElement("tr");
      addCell(row, profile.interface_alias);
      addCell(row, profile.network_category);
      addCell(row, profile.ipv4_connectivity);
      addCell(row, profile.ipv6_connectivity);
      networkBody.appendChild(row);
    }
  }

  const ruleBody = document.getElementById("firewallRulesTable");
  ruleBody.replaceChildren();
  if (!rules.length) {
    addEmptyRow(
      ruleBody,
      status.status === "success"
        ? "A recolha não devolveu regras Allow de entrada ativas."
        : "As regras de entrada não foram recolhidas.",
      6,
    );
  } else {
    for (const rule of rules.slice(0, 150)) {
      const row = document.createElement("tr");
      addCell(row, rule.display_name || rule.name);
      addCell(row, rule.profile);
      addCell(row, rule.protocol);
      addCell(row, displayList(rule.local_ports));
      addCell(row, displayList(rule.remote_addresses));
      addCell(row, [rule.program, rule.service].filter(Boolean).join(" / "));
      ruleBody.appendChild(row);
    }
  }
}

function displayStatus(value) {
  const labels = {
    running: "Em execução",
    unsupported: "Não suportado",
    stopped: "Parado",
    paused: "Em pausa",
    start_pending: "A iniciar",
    stop_pending: "A parar",
    success: "Sucesso",
    error: "Erro",
    inconclusive: "Inconclusivo",
    automatic: "Automático",
    manual: "Manual",
    disabled: "Desativado",
    boot: "Arranque",
    system: "Sistema",
    block: "Bloquear",
    allow: "Permitir",
    public: "Pública",
    private: "Privada",
    domain: "Domínio",
    enabled: "Ativa",
    disabled: "Desativada",
  };
  return labels[String(value || "").toLowerCase()] || value || "—";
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
    addCell(row, displayStatus(service.status));
    addCell(row, displayStatus(service.start_type));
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
    checks.push({ ...item, object_type: "Pasta", object_path: item.directory });
  }
  for (const item of Array.isArray(files) ? files : []) {
    checks.push({ ...item, object_type: "Ficheiro", object_path: item.executable_path });
  }
  if (checks.length === 0) {
    addEmptyRow(body, "Não existem resultados ACL nesta plataforma.", 8);
    return;
  }

  for (const item of checks.slice(0, 100)) {
    const analysis = item.analysis || {};
    const row = document.createElement("tr");
    addCell(row, item.object_path || item.object_type);
    addCell(row, item.service_name || "Desconhecido");
    addCell(row, displayStatus(item.status || "inconclusive"));
    const assessmentLabels = {
      potential_write_permissions_detected: "ACE Allow de escrita potencial",
      privileged_write_permissions_only: "Apenas ACE privilegiadas",
      no_allow_write_permissions_detected: "Sem ACE Allow de escrita",
      inconclusive: "Inconclusivo",
    };
    const assessment = analysis.assessment || analysis.reason || item.reason;
    addCell(row, assessmentLabels[assessment] || assessment || "Não avaliado");
    addCell(row, Array.isArray(analysis.potential_write_aces) ? analysis.potential_write_aces.length : 0);
    addCell(row, Array.isArray(analysis.privileged_write_aces) ? analysis.privileged_write_aces.length : 0);
    addCell(row, Array.isArray(analysis.deny_write_aces) ? analysis.deny_write_aces.length : 0);
    addCell(row, Array.isArray(analysis.unresolved_write_aces) ? analysis.unresolved_write_aces.length : 0);
    body.appendChild(row);
  }
}

function pathAssessmentLabel(status) {
  const labels = {
    exploitability_potential: "Direitos relevantes detetados",
    exploitability_not_observed: "Não observado",
    inconclusive: "Inconclusivo",
  };
  return labels[status] || displayStatus(status) || "Não avaliado";
}

function pathAssessmentClass(status) {
  if (status === "exploitability_potential") return "status-pending";
  if (status === "exploitability_not_observed") return "status-ready";
  if (status === "inconclusive") return "status-pending";
  return "status-pending";
}

function appendPathText(parent, tagName, className, value) {
  const node = document.createElement(tagName);
  if (className) node.className = className;
  node.textContent = value === null || value === undefined || value === ""
    ? "—"
    : String(value);
  parent.appendChild(node);
  return node;
}

function formatAceMask(value) {
  const mask = Number(value);
  if (!Number.isFinite(mask)) return "máscara não resolvida";
  return "0x" + (mask >>> 0).toString(16).toUpperCase().padStart(8, "0");
}

function appendAclEvidence(parent, title, analysis) {
  const panel = document.createElement("div");
  panel.className = "path-evidence-block";
  appendPathText(panel, "h4", "path-evidence-title", title);

  if (!analysis || typeof analysis !== "object" || analysis.status !== "success") {
    appendPathText(
      panel,
      "p",
      "path-evidence-empty",
      analysis?.reason || "ACL não recolhida ou avaliação inconclusiva.",
    );
    parent.appendChild(panel);
    return;
  }

  const groups = [
    {
      key: "potential_write_aces",
      label: "ACE Allow com direitos relevantes",
      className: "path-evidence-potential",
    },
    {
      key: "privileged_write_aces",
      label: "ACE de principais privilegiados",
      className: "path-evidence-privileged",
    },
    {
      key: "deny_write_aces",
      label: "ACE Deny relevantes (não calcula precedência)",
      className: "path-evidence-muted",
    },
    {
      key: "unresolved_write_aces",
      label: "ACE relevantes com identidade por resolver",
      className: "path-evidence-muted",
    },
    {
      key: "ignored_non_file_creation_aces",
      label: "Direitos observados que não criam ficheiros",
      className: "path-evidence-muted",
    },
  ];

  let visibleGroups = 0;
  for (const group of groups) {
    const entries = Array.isArray(analysis[group.key]) ? analysis[group.key] : [];
    if (!entries.length) continue;
    visibleGroups += 1;

    const block = document.createElement("div");
    block.className = "path-evidence-group " + group.className;
    appendPathText(block, "strong", "path-evidence-group-title", group.label);
    const list = document.createElement("ul");
    for (const ace of entries) {
      const identity = ace.identity || "Identidade não resolvida";
      const sid = ace.identity_sid ? " (" + ace.identity_sid + ")" : "";
      const rights = Array.isArray(ace.rights_labels) && ace.rights_labels.length
        ? ace.rights_labels.join(", ")
        : "direitos não descodificados";
      const accessType = ace.access_type || "Tipo ACE desconhecido";
      const inheritance = [
        ace.is_inherited === true ? "herdada" : "não marcada como herdada",
        ace.inheritance_flags || "sem flags de herança",
        ace.propagation_flags || "sem flags de propagação",
      ].join(" · ");
      const line = identity + sid + " · " + accessType + " · "
        + formatAceMask(ace.rights_value) + " · " + rights + " · " + inheritance;
      const item = document.createElement("li");
      item.textContent = line;
      if (ace.reason) item.title = ace.reason;
      list.appendChild(item);
    }
    block.appendChild(list);
    if (group.key === "ignored_non_file_creation_aces") {
      appendPathText(
        block,
        "p",
        "path-evidence-explanation",
        "Estas ACEs podem conceder outras operações no diretório, mas não concedem, por si só, o direito de criar um ficheiro candidato.",
      );
    }
    panel.appendChild(block);
  }

  if (!visibleGroups) {
    appendPathText(
      panel,
      "p",
      "path-evidence-empty",
      analysis.reason || "Não foram observadas ACEs relevantes nesta ACL.",
    );
  }
  parent.appendChild(panel);
}

function renderServicePathAssessments(assessments) {
  const container = document.getElementById("servicePathAssessments");
  const items = Array.isArray(assessments) ? assessments : [];
  container.replaceChildren();

  const candidates = items.flatMap(
    (item) => Array.isArray(item.candidates) ? item.candidates : [],
  );
  const potentialCount = items.filter(
    (item) => item.status === "exploitability_potential",
  ).length;
  const inconclusiveCount = items.filter(
    (item) => item.status === "inconclusive",
  ).length;
  setText(
    "servicePathAssessmentCount",
    items.length + " serviço(s) · " + candidates.length + " candidato(s) · "
      + potentialCount + " com direitos relevantes · "
      + inconclusiveCount + " serviço(s) inconclusivo(s)",
  );

  if (!items.length) {
    appendPathText(
      container,
      "p",
      "empty-cell",
      "Não foram recolhidas avaliações SSI-002 nesta plataforma ou nesta inspeção.",
    );
    return;
  }

  for (const assessment of items) {
    const serviceCard = document.createElement("article");
    serviceCard.className = "path-service-card";

    const header = document.createElement("div");
    header.className = "path-card-header";
    appendPathText(
      header,
      "h3",
      "path-service-title",
      assessment.service_name || assessment.display_name || "Serviço sem nome",
    );
    const serviceStatus = document.createElement("span");
    serviceStatus.className = "status-pill " + pathAssessmentClass(assessment.status);
    serviceStatus.textContent = pathAssessmentLabel(assessment.status);
    header.appendChild(serviceStatus);
    serviceCard.appendChild(header);

    appendPathText(
      serviceCard,
      "p",
      "path-binary",
      "Caminho configurado: " + (assessment.binary_path || "—"),
    );
    appendPathText(
      serviceCard,
      "p",
      "path-assessment-reason",
      assessment.reason || "Sem explicação adicional.",
    );

    const intended = assessment.intended_executable;
    if (intended) {
      const intendedBlock = document.createElement("div");
      intendedBlock.className = "path-intended-block";
      const intendedStatus = intended.assessment === "no_non_privileged_write_permissions_observed"
        ? "Sem escrita não privilegiada observada"
        : intended.assessment === "potential_write_permissions_detected"
          ? "Direitos de escrita relevantes detetados"
          : pathAssessmentLabel(intended.assessment);
      appendPathText(
        intendedBlock,
        "strong",
        "path-subheading",
        "Executável configurado: " + (intended.path || assessment.executable_path || "—")
          + " · " + (intended.exists === true ? "existe" : intended.exists === false ? "não existe" : "existência desconhecida")
          + " · " + intendedStatus,
      );
      appendAclEvidence(
        intendedBlock,
        "ACL do executável real",
        intended.file_acl_analysis,
      );
      appendAclEvidence(
        intendedBlock,
        "ACL da pasta do executável real · " + (intended.nearest_existing_parent || "diretório não identificado"),
        intended.parent_directory_analysis,
      );
      serviceCard.appendChild(intendedBlock);
    }

    const grid = document.createElement("div");
    grid.className = "path-candidate-grid";
    const serviceCandidates = Array.isArray(assessment.candidates)
      ? assessment.candidates
      : [];
    if (!serviceCandidates.length) {
      appendPathText(
        grid,
        "p",
        "path-evidence-empty",
        "Não foi possível gerar candidatos seguros para este caminho.",
      );
    }

    for (const candidate of serviceCandidates) {
      const candidateCard = document.createElement("article");
      candidateCard.className = "path-candidate-card";

      const candidateHeader = document.createElement("div");
      candidateHeader.className = "path-card-header";
      appendPathText(
        candidateHeader,
        "h3",
        "path-candidate-title",
        candidate.path || "Candidato sem caminho",
      );
      const candidateStatus = document.createElement("span");
      candidateStatus.className = "status-pill " + pathAssessmentClass(candidate.status);
      candidateStatus.textContent = pathAssessmentLabel(candidate.status);
      candidateHeader.appendChild(candidateStatus);
      candidateCard.appendChild(candidateHeader);

      appendPathText(
        candidateCard,
        "p",
        "path-candidate-facts",
        "Ficheiro candidato: "
          + (candidate.exists === true ? "existe" : candidate.exists === false ? "não existe" : "existência desconhecida")
          + " · Pasta mais próxima: "
          + (candidate.nearest_existing_parent || "não identificada"),
      );
      appendPathText(
        candidateCard,
        "p",
        "path-assessment-reason",
        candidate.reason || "Sem explicação adicional.",
      );
      appendAclEvidence(
        candidateCard,
        "ACL da pasta candidata · " + (candidate.nearest_existing_parent || "diretório não identificado"),
        candidate.parent_directory_analysis,
      );
      if (candidate.file_acl_analysis) {
        appendAclEvidence(
          candidateCard,
          "ACL do ficheiro candidato",
          candidate.file_acl_analysis,
        );
      }
      grid.appendChild(candidateCard);
    }

    serviceCard.appendChild(grid);
    container.appendChild(serviceCard);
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
  renderCollectionStatus(
    report.collection_status || {},
    (window.ssiSummary || {}).collection || {},
  );
  renderFindings(report.security_findings || []);
  renderServicePathAssessments(report.service_path_assessments || []);
  renderListeners(report.listening_ports || []);
  renderUdpEndpoints(report.udp_endpoints || []);
  renderFirewallSnapshot(report.firewall || {}, report.collection_status || {});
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
  elements.scanButtonText.textContent = "A solicitar…";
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
