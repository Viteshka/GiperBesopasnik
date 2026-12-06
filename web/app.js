const form = document.querySelector("#scan-form");
const repositoryInput = document.querySelector("#repository-url");
const message = document.querySelector("#form-message");
const submitButton = form.querySelector("button[type='submit']");
const resultSection = document.querySelector("#result-section");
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

function renderFindings(findings) {
  findingsList.replaceChildren();
  if (!findings.length) {
    findingsList.append(textNode("div", "Срабатываний не найдено. Это не заменяет ручную проверку.", "empty-state"));
    return;
  }
  findings.forEach((finding) => {
    const item = document.createElement("article");
    item.className = `finding severity-${finding.severity}`;
    const severityBar = document.createElement("div");
    severityBar.className = "finding-severity";
    item.append(severityBar);
    const body = document.createElement("div");
    body.append(textNode("p", `${finding.id} / ${finding.rule_id} / ${finding.severity.toUpperCase()}`, "finding-rule"));
    body.append(textNode("h4", finding.title));
    body.append(textNode("p", finding.description));
    body.append(textNode("p", `Рекомендация: ${finding.recommendation}`));
    body.append(textNode("p", `${finding.target}${finding.line ? ` : строка ${finding.line}` : ""}`, "finding-meta"));
    item.append(body);
    findingsList.append(item);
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
    const hint = error.hint ? ` ${error.hint}` : "";
    errorsBlock.append(textNode("p", `${error.code}: ${error.message}.${hint}`, "error-item"));
  });
}

function renderReport(report, downloadUrl) {
  const status = report.summary.status;
  resultSection.hidden = false;
  resultStatus.className = `result-status status-${status}`;
  resultStatus.textContent = `${status.toUpperCase()} / ${report.summary.total_findings} НАХОДОК / ${report.summary.files_checked} ФАЙЛОВ ПРОВЕРЕНО`;
  renderSummary(report.summary);
  renderFindings(report.findings);
  renderErrors(report.errors);
  scanMeta.textContent = `Режим: ${report.input.sast_engine.toUpperCase()} / Этапов: ${report.stages.length} / Ошибок: ${report.summary.error_count}`;
  downloadLink.href = downloadUrl;
  downloadLink.hidden = false;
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

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const repositoryUrl = repositoryInput.value.trim();
  if (!repositoryUrl) {
    setMessage("Добавьте ссылку на публичный GitHub-репозиторий.", true);
    repositoryInput.focus();
    return;
  }

  submitButton.disabled = true;
  submitButton.textContent = "ПРОВЕРЯЕМ...";
  setMessage("Скачиваем архив и запускаем статический анализ.");
  try {
    const response = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ repository_url: repositoryUrl, engine: selectedEngine }),
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || "REQUEST_FAILED");
    renderReport(payload.report, payload.download_url);
    setMessage("Отчёт сформирован. JSON доступен для скачивания.");
  } catch (error) {
    setMessage(`Не удалось выполнить запрос: ${error.message}.`, true);
  } finally {
    submitButton.disabled = false;
    submitButton.textContent = "ЗАПУСТИТЬ ПРОВЕРКУ";
  }
});
