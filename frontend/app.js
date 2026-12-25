"use strict";

// Resource names come from the scanned account, so page content is always added
// as text, never as HTML.

const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
const SERVICES = ["S3", "IAM", "EC2"];
const TREND_LENGTH = 12;

const $ = (id) => document.getElementById(id);
const charts = {};
let current = null; // the scan being shown, with its findings
let history = []; // all scans, newest first, without findings

const label = (severity) => severity[0] + severity.slice(1).toLowerCase();
const total = (scan) => SEVERITIES.reduce((sum, name) => sum + scan.counts[name], 0);
const accountName = (scan) => (scan.mode === "demo" ? "Demo (simulated)" : `AWS ${scan.account_id}`);
const cssColor = (name) => getComputedStyle(document.documentElement).getPropertyValue(`--${name}`).trim();
const formatDate = (scan, options = { dateStyle: "medium", timeStyle: "short" }) =>
  new Date(scan.started_at).toLocaleString(undefined, options);

function element(tag, { className = "", text = "" } = {}, ...children) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== "") node.textContent = text;
  node.append(...children);
  return node;
}

function severityLabel(severity) {
  return element("span", { className: "severity" },
    element("span", { className: `dot ${severity.toLowerCase()}` }), label(severity));
}

async function api(path, options) {
  let response;
  try {
    response = await fetch(path, options);
  } catch {
    throw new Error("Could not reach the scanner. Check that the server is still running.");
  }
  const body = await response.json().catch(() => null);
  if (!response.ok) {
    const detail = typeof body?.detail === "string" ? body.detail : "";
    throw new Error(detail || `The request failed (${response.status}).`);
  }
  return body;
}

function showError(error) {
  $("error").textContent = error ? error.message : "";
  $("error").hidden = !error;
}

/* ---------- Loading and scanning ---------- */

async function refreshHistory() {
  history = await api("/api/scans");
}

async function showScan(id) {
  try {
    current = await api(`/api/scans/${id}`);
    showError(null);
    render();
  } catch (error) {
    showError(error);
  }
}

async function runScan(event) {
  event.preventDefault();
  showError(null);
  $("run").disabled = true;
  $("run").textContent = "Scanning...";
  $("status").textContent = "Scan running. This can take up to a minute.";
  try {
    current = await api("/api/scans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mode: $("mode").value }),
    });
    await refreshHistory();
    render();
  } catch (error) {
    showError(error);
  } finally {
    $("run").disabled = false;
    $("run").textContent = "Run scan";
    $("status").textContent = "";
  }
}

/* ---------- Drawing the page ---------- */

function render() {
  $("empty").hidden = Boolean(current);
  $("results").hidden = !current;
  if (!current) return;

  $("scan-info").textContent = `${accountName(current)}, scanned ${formatDate(current)}`;
  $("incomplete").hidden = current.errors.length === 0;
  $("incomplete-list").replaceChildren(...current.errors.map((text) => element("li", { text })));
  renderTiles();
  renderFindings();
  renderHistory();
  renderCharts();
}

function renderTiles() {
  const tile = (name, value, dot) => element("div", { className: "tile" },
    element("div", { className: "label" }, ...(dot ? [dot] : []), name),
    element("div", { className: "value", text: value }));
  $("tiles").replaceChildren(
    tile("Total findings", total(current)),
    ...SEVERITIES.map((severity) => tile(label(severity), current.counts[severity],
      element("span", { className: `dot ${severity.toLowerCase()}` }))),
  );
}

function renderFindings() {
  const search = $("search").value.trim().toLowerCase();
  const severity = $("severity-filter").value;
  const service = $("service-filter").value;
  const visible = current.findings.filter((finding) =>
    (!severity || finding.severity === severity)
    && (!service || finding.service === service)
    && Object.values(finding).join(" ").toLowerCase().includes(search));

  $("findings").replaceChildren(...visible.flatMap(findingRows));
  $("no-findings").hidden = visible.length > 0;
  if (current.findings.length) {
    $("no-findings").textContent = "No findings match these filters.";
  } else if (current.errors.length) {
    $("no-findings").textContent = "No problems found in the parts that could be checked.";
  } else {
    $("no-findings").textContent = "No problems found.";
  }
}

function findingRows(finding, index) {
  const toggle = element("button", { className: "link toggle", text: finding.title });
  toggle.type = "button";
  toggle.setAttribute("aria-expanded", "false");
  toggle.setAttribute("aria-controls", `detail-${index}`);

  const row = element("tr", {},
    element("td", {}, severityLabel(finding.severity)),
    element("td", {}, toggle),
    element("td", { className: "resource", text: finding.resource }),
    element("td", { text: finding.service }),
    element("td", { text: finding.region }));

  const cell = element("td", { className: "detail" },
    element("p", {}, element("strong", { text: "Why it matters: " }), finding.description),
    element("p", {}, element("strong", { text: "How to fix it: " }), finding.remediation));
  cell.colSpan = 4;
  const detail = element("tr", {}, element("td"), cell);
  detail.id = `detail-${index}`;
  detail.hidden = true;

  toggle.addEventListener("click", () => {
    detail.hidden = !detail.hidden;
    row.classList.toggle("open", !detail.hidden);
    toggle.setAttribute("aria-expanded", String(!detail.hidden));
  });
  return [row, detail];
}

function renderHistory() {
  $("history").replaceChildren(...history.map((scan) => {
    const open = element("button", { className: "link", text: formatDate(scan) });
    open.type = "button";
    open.addEventListener("click", () => showScan(scan.id));
    const row = element("tr", {},
      element("td", {}, open, scan.errors.length ? " (incomplete)" : ""),
      element("td", { text: accountName(scan) }),
      ...SEVERITIES.map((name) => element("td", { className: "num", text: scan.counts[name] })),
      element("td", { className: "num", text: total(scan) }));
    if (scan.id === current.id) {
      row.className = "current";
      open.setAttribute("aria-current", "true");
    }
    return row;
  }));
}

/* ---------- Charts ---------- */

function renderCharts() {
  if (typeof Chart === "undefined") {
    // Chart.js loads from the internet; every number is also in the tables.
    document.querySelectorAll(".chart").forEach((box) => {
      box.textContent = "Charts need an internet connection. The tables below have the same data.";
    });
    return;
  }

  const count = (service, severity) => current.findings.filter(
    (finding) => finding.service === service && finding.severity === severity).length;
  drawStackedBars("service-chart", "y", SERVICES,
    (severity) => SERVICES.map((service) => count(service, severity)));

  // Only compare scans of the same account.
  const scans = history
    .filter((scan) => scan.mode === current.mode && scan.account_id === current.account_id)
    .slice(0, TREND_LENGTH)
    .reverse();
  drawStackedBars("trend-chart", "x",
    scans.map((scan) => [
      formatDate(scan, { day: "numeric", month: "short" }),
      formatDate(scan, { hour: "2-digit", minute: "2-digit" }),
    ]),
    (severity) => scans.map((scan) => scan.counts[severity]));
}

function drawStackedBars(id, categoryAxis, labels, valuesFor) {
  const [ink, line, surface] = ["ink-2", "line", "surface"].map(cssColor);
  const datasets = SEVERITIES.map((severity) => ({
    label: label(severity),
    data: valuesFor(severity),
    backgroundColor: cssColor(severity.toLowerCase()),
    maxBarThickness: 24,
    // A surface-coloured edge leaves a small gap between stacked segments.
    borderColor: surface,
    borderWidth: categoryAxis === "y" ? { right: 2 } : { top: 2 },
    borderSkipped: false,
  }));
  const valueAxis = categoryAxis === "y" ? "x" : "y";

  $(id).setAttribute("aria-label", labels.map((name, i) =>
    `${[name].flat().join(" ")}: ${datasets.map((set) => `${set.data[i]} ${set.label}`).join(", ")}`,
  ).join("; "));

  charts[id]?.destroy();
  charts[id] = new Chart($(id), {
    type: "bar",
    data: { labels, datasets },
    options: {
      indexAxis: categoryAxis,
      maintainAspectRatio: false,
      animation: false,
      interaction: { mode: "index", axis: categoryAxis, intersect: false },
      scales: {
        [categoryAxis]: {
          stacked: true, grid: { display: false }, border: { color: line }, ticks: { color: ink },
        },
        [valueAxis]: {
          stacked: true, beginAtZero: true, grid: { color: line }, border: { display: false },
          ticks: { color: ink, precision: 0 },
        },
      },
      plugins: {
        legend: {
          position: "bottom",
          labels: { color: ink, usePointStyle: true, pointStyle: "circle", boxHeight: 7 },
        },
      },
    },
  });
}

/* ---------- Start ---------- */

async function start() {
  SEVERITIES.forEach((name) => $("severity-filter").add(new Option(label(name), name)));
  SERVICES.forEach((name) => $("service-filter").add(new Option(name, name)));
  $("scan-form").addEventListener("submit", runScan);
  $("search").addEventListener("input", renderFindings);
  $("severity-filter").addEventListener("change", renderFindings);
  $("service-filter").addEventListener("change", renderFindings);
  matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => current && renderCharts());

  try {
    await refreshHistory();
    if (history.length) await showScan(history[0].id);
    else render();
  } catch (error) {
    showError(error);
  }
}

start();
