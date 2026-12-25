"use strict";

function renderSingleResult(container, data) {
  container.replaceChildren();
  container.hidden = false;

  const header = document.createElement("div");
  const badge = document.createElement("span");
  badge.className = `badge ${data.verdict}`;
  badge.textContent = `${data.verdict} (${data.risk_score}/100)`;

  const meta = document.createElement("span");
  meta.style.marginLeft = "0.75rem";
  meta.style.color = "#94a3b8";
  meta.style.fontSize = "0.85rem";
  meta.textContent = `ML probability: ${(data.ml_probability * 100).toFixed(1)}% · Host entropy: ${data.features.host_entropy}`;

  header.append(badge, meta);
  container.appendChild(header);

  if (data.reasons && data.reasons.length > 0) {
    const ul = document.createElement("ul");
    ul.className = "reason-list";
    for (const reason of data.reasons) {
      const li = document.createElement("li");
      li.textContent = reason;
      ul.appendChild(li);
    }
    container.appendChild(ul);
  }
}

document.getElementById("single-scan-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const input = document.getElementById("url-input");
  const resultBox = document.getElementById("single-result");
  const res = await fetch("/api/scan", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url: input.value }),
  });
  const data = await res.json();
  renderSingleResult(resultBox, data);
});

document.getElementById("load-samples").addEventListener("click", () => {
  document.getElementById("batch-input").value = [
    "https://docs.python.org/3/library/urllib.parse.html",
    "http://paypa1-secure-verify-account.tk/login.php",
    "http://xn--pple-43d.com/icloud/signin/verify",
    "http://192.168.100.24/paypal/verify-account/login.html",
    "https://github.com/hashtagger01/arxos",
  ].join("\n");
});

document.getElementById("batch-scan-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const lines = document
    .getElementById("batch-input")
    .value.split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);
  if (lines.length === 0) return;

  const res = await fetch("/api/scan-batch", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ urls: lines.slice(0, 50) }),
  });
  const payload = await res.json();
  const tbody = document.getElementById("batch-tbody");
  tbody.replaceChildren();

  for (const row of payload.results) {
    const tr = document.createElement("tr");

    const urlCell = document.createElement("th");
    urlCell.className = "url-cell";
    urlCell.scope = "row";
    urlCell.textContent = row.url;

    const verdictCell = document.createElement("td");
    const badge = document.createElement("span");
    badge.className = `badge ${row.verdict}`;
    badge.textContent = row.verdict;
    verdictCell.appendChild(badge);

    const riskCell = document.createElement("td");
    riskCell.textContent = `${row.risk_score}/100`;

    const mlCell = document.createElement("td");
    mlCell.textContent = `${(row.ml_probability * 100).toFixed(1)}%`;

    const reasonsCell = document.createElement("td");
    reasonsCell.textContent = row.reasons.length ? row.reasons.slice(0, 2).join(" ") : "None flagged";

    tr.append(urlCell, verdictCell, riskCell, mlCell, reasonsCell);
    tbody.appendChild(tr);
  }
  document.getElementById("batch-table-region").hidden = false;
});

(async function loadMetrics() {
  const res = await fetch("/api/metrics");
  if (!res.ok) return;
  const data = await res.json();
  const chosen = data.models[data.selected_model];
  const grid = document.getElementById("metrics-grid");
  const cards = [
    ["Selected Model", data.selected_model.replace("_", " ")],
    ["ROC-AUC", chosen.roc_auc.toFixed(4)],
    ["F1 Score", chosen.f1.toFixed(4)],
    ["Precision", chosen.precision.toFixed(4)],
    ["Recall", chosen.recall.toFixed(4)],
    ["Dataset URLs", String(data.dataset_size)],
  ];
  for (const [label, value] of cards) {
    const card = document.createElement("div");
    card.className = "metric-card";
    const lbl = document.createElement("div");
    lbl.className = "metric-label";
    lbl.textContent = label;
    const val = document.createElement("div");
    val.className = "metric-val";
    val.textContent = value;
    card.append(lbl, val);
    grid.appendChild(card);
  }
})();
