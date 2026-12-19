const teamMode = document.querySelector("#team-mode");
function selectedTeam() {
  return teamMode.querySelector("input:checked").value;
}
function updateTeamDescription() {
  document.querySelector("#team-description").textContent = selectedTeam() === "blue"
    ? "Приоритет исправлений и критерии повторной проверки."
    : "Предпосылки риска, свидетельства в коде и возможные ложные срабатывания.";
}
teamMode.addEventListener("change", updateTeamDescription);
updateTeamDescription();

const form = document.querySelector("#scan-form");
const repositoryInput = document.querySelector("#repository-url");
const message = document.querySelector("#form-message");
const submitButton = form.querySelector("button[type='submit']");
const resultSection = document.querySelector("#result-section");
const waitPanel = document.querySelector("#scan-wait");
const resultStatus = document.querySelector("#result-status");
const summaryGrid = document.querySelector("#summary-grid");
const findingsList = document.querySelector("#findings-list");
const errorsBlock = document.querySelector("#errors-block");
const downloadLink = document.querySelector("#download-report");
const scanMeta = document.querySelector("#scan-meta");
const engineButtons = [...document.querySelectorAll(".engine-option")];
let selectedEngine = "builtin";

function setMessage(text, isError = false) {
  message.textContent = text;
  message.classList.toggle("is-error", isError);
}

function textNode(tagName, value, className = "") {
  const element = document.createElement(tagName);
  element.textContent = value;
  if (className) element.className = className;
  return element;
}

function renderSummary(summary) {
  summaryGrid.replaceChildren();
  const labels = [
    ["critical", "CRITICAL"],
    ["high", "HIGH"],
    ["medium", "MEDIUM"],
    ["low", "LOW"],
    ["info", "INFO"],
  ];
  labels.forEach(([key, label]) => {
    const metric = document.createElement("div");
    metric.className = "metric";
    metric.append(textNode("span", String(summary.by_severity[key] || 0), "metric-value"));
    metric.append(textNode("span", label, "metric-label"));
    summaryGrid.append(metric);
  });
}

const dossier = document.querySelector("#dossier");

function dossierCard(title, summary, marker, fields, severity) {
  const card = document.createElement("button");
  card.type = "button";
  card.className = `finding severity-${severity}`;
  card.setAttribute("aria-haspopup", "dialog");
  card.append(textNode("span", marker, "finding-rule"), textNode("strong", title, "finding-title"));
  if (summary && summary !== title) card.append(textNode("span", summary, "finding-summary"));
  card.append(textNode("span", "Открыть досье", "finding-action"));
  card.addEventListener("click", () => {
    const details = document.querySelector("#dossier-details");
    details.replaceChildren();
    document.querySelector("#dossier-title").textContent = title;
    for (const [label, value] of fields) {
      if (value) details.append(textNode("dt", label), textNode("dd", value));
    }
    dossier.showModal();
  });
  return card;
}

function renderFindings(findings, explanations, severity) {
  findingsList.replaceChildren();
  if (!findings.length) {
    findingsList.append(textNode("div", "Срабатываний не найдено. Это не заменяет ручную проверку.", "empty-state"));
    return;
  }
  const visible = severity ? findings.filter(item => item.severity === severity) : findings;
  if (!visible.length) {
    findingsList.append(textNode("div", "Находок выбранной критичности нет.", "empty-state"));
  }
  visible.forEach((finding) => {
    const explanation = explanations.get(finding.id);
    const marker = [finding.id, finding.severity.toUpperCase(),
                    finding.training_example && "Учебный пример"].filter(Boolean).join(" · ");
    const assessment = selectedTeam() === "red";
    const focus = assessment ? finding.evidence : finding.recommendation;
    findingsList.append(dossierCard(finding.title, focus || finding.description, marker, [
      ["Расположение", finding.target || "Не указано"],
      ["Строка", finding.line],
      ["Правило", finding.rule_id],
      ["Критичность", finding.severity],
      ["Уверенность правила", finding.confidence],
      ["Описание", finding.description],
      ["Что обнаружено", finding.evidence],
      ["Рекомендация", finding.recommendation],
      ["Пояснение модели", explanation?.explanation],
      ["Рекомендация модели", explanation?.recommendation],
      ["Как проверить вручную", explanation?.manual_check],
    ], finding.severity));
  });
}

function renderErrors(errors) {
  errorsBlock.replaceChildren();
  if (!errors.length) {
    errorsBlock.hidden = true;
    return;
  }
  errorsBlock.hidden = false;
  errorsBlock.append(textNode("h3", "ТЕХНИЧЕСКИЕ ОШИБКИ"));
  errors.forEach((error) => {
    errorsBlock.append(dossierCard(error.message, `Этап: ${error.stage}`, error.code, [
      ["Код ошибки", error.code],
      ["Этап проверки", error.stage],
      ["Объект проверки", error.target || "В отчёте не указан"],
      ["Рекомендация", error.hint || "Проверьте параметры этого этапа и повторите проверку."],
    ], "high"));
  });
}

const historyMenu = document.querySelector("#scan-history");
let recentReports = [];
try {
  const saved = JSON.parse(sessionStorage.getItem("scan-history") || "[]");
  if (Array.isArray(saved)) recentReports = saved.slice(0, 5);
} catch { /* Хранилище вкладки может быть отключено. */ }

function updateHistoryMenu() {
  historyMenu.length = 1;
  recentReports.forEach((entry, index) => {
    const target = entry.input.github_repo || entry.input.path || entry.input.url || "Отчёт";
    historyMenu.add(new Option(`${new Date(entry.generated_at).toLocaleString()} · ${target}`, String(index)));
  });
}
updateHistoryMenu();
historyMenu.onchange = () => {
  if (historyMenu.value === "") return;
  const entry = recentReports[Number(historyMenu.value)];
  if (previousDownload) URL.revokeObjectURL(previousDownload);
  previousDownload = URL.createObjectURL(new Blob([JSON.stringify(entry, null, 2)], {type:"application/json"}));
  renderReport(entry, previousDownload, false);
};

function renderReport(report, downloadUrl, remember = true) {
  const status = report.summary.status;
  resultSection.hidden = false;
  resultStatus.className = `result-status status-${status}`;
  resultStatus.textContent = `${status.toUpperCase()} / ${report.summary.total_findings} НАХОДОК / ${report.summary.files_checked} ФАЙЛОВ ПРОВЕРЕНО`;
  if (report.summary.training_findings) {
    resultStatus.textContent += ` / ИЗ НИХ УЧЕБНЫХ: ${report.summary.training_findings}`;
  }
  renderSummary(report.summary);
  document.querySelector("#planning-status").textContent = report.planning
    ? [report.input.strategy || "Агент",
       {ok: "План модели", fallback: "Резервный план", error: "Ошибка планирования"}[report.planning.status],
       report.planning.error_code, report.planning.steps?.map(step => step.tool).join(" → ")
      ].filter(Boolean).join(" · ")
    : "План: фиксированные проверки";
  const analysis = report.llm_analysis;
  const apiError = report.errors.find(error => error.code === analysis.error_code && error.stage === "llm");
  let apiStatus = "Запрос отключён.";
  if (analysis.status === "ok") {
    apiStatus = `Ответ получен от ${analysis.model}. Пояснений в JSON: ${analysis.items.length}.`;
  } else if (analysis.status === "error") {
    apiStatus = `Пояснения не получены. ${apiError?.message || analysis.error_code}`;
  } else if (report.tool.llm_enabled) {
    apiStatus = report.summary.status === "error"
      ? "Запрос пропущен из-за ошибки проверки."
      : "Запрос пропущен: нет находок для пояснения.";
  }
  document.querySelector("#llm-status").textContent = `API нейросети — ${apiStatus}`;
  const filter = document.querySelector("#severity-filter");
  const explanations = new Map(analysis.items.map(item => [item.finding_id, item]));
  filter.value = "";
  filter.onchange = () => {
    const assessment = selectedTeam() === "red";
    document.querySelector("#team-title").textContent = assessment ? "СВИДЕТЕЛЬСТВА И ПОКРЫТИЕ" : "ПЛАН ИСПРАВЛЕНИЙ";
    const stages = report.stages.map(stage => `${stage.name}: ${stage.status} (${stage.checked})`);
    const priorities = report.findings.filter(f => ["high", "critical"].includes(f.severity)).length;
    document.querySelector("#team-summary").textContent = assessment
      ? `Этапы проверки: ${stages.join(" · ") || "нет выполненных этапов"}. Проверено URL: ${report.summary.urls_checked}.`
      : `Высокий и критический приоритет: ${priorities}. Исправления указаны в карточках.`;
    renderFindings(report.findings, explanations, filter.value);
  };
  document.querySelector("#team-mode").onchange = filter.onchange;
  filter.onchange();
  renderErrors(report.errors);
  scanMeta.textContent = `Режим: ${(report.input.sast_engine || "SAST").toUpperCase()} / Этапов: ${report.stages.length} / Ошибок: ${report.summary.error_count}`;
  downloadLink.href = downloadUrl;
  downloadLink.hidden = false;
  if (remember) {
    recentReports = [report, ...recentReports.filter(entry => entry.generated_at !== report.generated_at)].slice(0, 5);
    try { sessionStorage.setItem("scan-history", JSON.stringify(recentReports)); } catch { /* Доступно в памяти вкладки. */ }
    updateHistoryMenu();
    historyMenu.value = "0";
  }
  resultSection.scrollIntoView({ behavior: "smooth", block: "start" });
}

engineButtons.forEach((button) => {
  button.addEventListener("click", () => {
    selectedEngine = button.dataset.engine;
    engineButtons.forEach((option) => {
      const isSelected = option === button;
      option.classList.toggle("is-selected", isSelected);
      option.setAttribute("aria-pressed", String(isSelected));
    });
  });
});

document.querySelector("#example-button").addEventListener("click", () => {
  repositoryInput.value = "https://github.com/Viteshka/schedule";
  repositoryInput.focus();
  setMessage("Пример подставлен. Запустите проверку, когда будете готовы.");
});

const pagesMode = location.hostname.endsWith(".github.io");
let previousDownload;
const reportFile = document.querySelector("#report-file");
document.querySelector("#open-report").onclick = () => reportFile.click();
reportFile.onchange = async () => {
  const file = reportFile.files[0];
  if (!file) return;
  const url = URL.createObjectURL(file);
  try {
    const report = JSON.parse(await file.text());
    if (report.schema_version !== "1.0") throw new Error();
    renderReport(report, url);
    if (previousDownload) URL.revokeObjectURL(previousDownload);
    previousDownload = url;
    downloadLink.download = "security-report.json";
    setMessage("Отчёт открыт из файла.");
  } catch {
    URL.revokeObjectURL(url);
    resultSection.hidden = true;
    setMessage("Выберите JSON-отчёт security-check версии 1.0.", true);
  } finally {
    reportFile.value = "";
  }
};
if (pagesMode) {
  for (const control of document.querySelectorAll('#use-llm, #use-agent, [data-engine="both"]')) {
    control.disabled = true;
    control.checked = false;
  }
  const actions = textNode("a", "Запустить AST + Semgrep с пояснениями LLM в GitHub Actions");
  actions.href = "https://github.com/Viteshka/GiperBesopasnik/actions/workflows/scan.yml";
  document.querySelector(".llm-option").before(actions);
}

async function browserAnalysis(url) {
  const worker = new Worker("./pages-worker.js");
  try {
    const report = await new Promise((resolve, reject) => {
      worker.onmessage = ({ data }) => data.error ? reject(new Error(data.error)) : resolve(data.report);
      worker.onerror = () => reject(new Error("Не удалось запустить анализатор в браузере."));
      worker.postMessage(url);
    });
    if (previousDownload) URL.revokeObjectURL(previousDownload);
    previousDownload = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], {type:"application/json"}));
    downloadLink.download = "security-report.json";
    return {report, download_url: previousDownload};
  } finally { worker.terminate(); }
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const repositoryUrl = repositoryInput.value.trim();
  if (!repositoryUrl) {
    setMessage("Добавьте ссылку на публичный GitHub-репозиторий.", true);
    repositoryInput.focus();
    return;
  }

  submitButton.disabled = true;
  resultSection.hidden = true;
  waitPanel.hidden = false;
  waitPanel.scrollIntoView({ block: "nearest" });
  submitButton.textContent = "ПРОВЕРЯЕМ...";
  setMessage("");
  try {
    let payload;
    if (pagesMode) {
      payload = await browserAnalysis(repositoryUrl);
    } else {
      const response = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ repository_url: repositoryUrl, engine: selectedEngine, llm: document.querySelector("#use-llm").checked, agent: document.querySelector("#use-agent").checked, strategy: selectedTeam() }),
    });
      if (!response.headers.get("content-type")?.includes("application/json")) {
        throw new Error(`Сервер проверки недоступен (HTTP ${response.status})`);
      }
      payload = await response.json();
      if (!response.ok) throw new Error(payload.error || "REQUEST_FAILED");
    }
    waitPanel.hidden = true;
    renderReport(payload.report, payload.download_url);
    setMessage("Отчёт сформирован. JSON доступен для скачивания.");
  } catch (error) {
    setMessage(`Не удалось выполнить запрос: ${error.message}.`, true);
  } finally {
    waitPanel.hidden = true;
    submitButton.disabled = false;
    submitButton.textContent = "ЗАПУСТИТЬ ПРОВЕРКУ";
  }
});
