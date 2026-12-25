const scanBtn = document.getElementById("scan-btn");
const statusEl = document.getElementById("status");
const countsEl = document.getElementById("counts");
const exportControlsEl = document.getElementById("export-controls");
const copyPromptBtn = document.getElementById("copy-prompt-btn");
const downloadMdBtn = document.getElementById("download-md-btn");
const includeInfoEl = document.getElementById("include-info");
const exportMsgEl = document.getElementById("export-msg");
const resultsEl = document.getElementById("results");

const ORDER = { fail: 0, warn: 1, error: 2, info: 3, pass: 4 };
let lastReport = null;

function sortFindings(findings) {
  return [...findings].sort((a, b) => (ORDER[a.status] ?? 9) - (ORDER[b.status] ?? 9));
}

function getExportItems(report) {
  const allowed = includeInfoEl.checked
    ? new Set(["fail", "warn", "info"])
    : new Set(["fail", "warn"]);
  return sortFindings(report.findings).filter((f) => allowed.has(f.status));
}

function buildFixPrompt(report) {
  const items = getExportItems(report);
  if (items.length === 0) return null;

  const lines = [
    `I ran a passive client-side security scan (Site Guard) on ${report.url} at ${report.scannedAt}.`,
    "Please help me review and fix each finding below in my codebase without breaking existing functionality.",
    "Explain which config or source file needs each change, and confirm false positives if an item is expected (e.g., analytics cookies or dynamic tag scripts).",
    "",
  ];

  items.forEach((f, idx) => {
    lines.push(`${idx + 1}. [${f.status.toUpperCase()}] ${f.title} (${f.owasp})`);
    lines.push(`   Finding: ${f.summary}`);
    for (const d of f.details) {
      lines.push(`   - ${d}`);
    }
    if (f.fix) {
      lines.push(`   Suggested fix: ${f.fix}`);
    }
    lines.push("");
  });

  return lines.join("\n").trim();
}

function buildMarkdownReport(report) {
  const lines = [
    `# Site Guard Report — ${new URL(report.url).hostname}`,
    "",
    `- **URL:** ${report.url}`,
    `- **Scanned:** ${report.scannedAt}`,
    `- **Mode:** Passive client-side checks only (does not test server-side logic or auth)`,
    "",
    "## Findings",
    "",
  ];

  for (const f of sortFindings(report.findings)) {
    lines.push(`### [${f.status.toUpperCase()}] ${f.title}`);
    lines.push(`- **OWASP:** ${f.owasp}`);
    lines.push(`- **Summary:** ${f.summary}`);
    if (f.details.length > 0) {
      lines.push("- **Details:**");
      for (const d of f.details) {
        lines.push(`  - ${d}`);
      }
    }
    if (f.fix && f.status !== "pass") {
      lines.push(`- **Suggested fix:** ${f.fix}`);
    }
    lines.push("");
  }

  return lines.join("\n");
}

function renderCounts(findings) {
  countsEl.replaceChildren();
  const buckets = { fail: 0, warn: 0, info: 0, pass: 0 };
  for (const f of findings) {
    if (f.status === "error") buckets.fail++;
    else if (f.status in buckets) buckets[f.status]++;
  }
  for (const [label, count] of Object.entries(buckets)) {
    const pill = document.createElement("span");
    pill.className = `badge ${label}`;
    pill.textContent = `${count} ${label}`;
    countsEl.append(pill);
  }
  countsEl.classList.remove("hidden");
}

function renderFindings(report) {
  resultsEl.replaceChildren();
  for (const f of sortFindings(report.findings)) {
    const card = document.createElement("div");
    card.className = "card";

    const top = document.createElement("div");
    top.className = "card-top";

    const title = document.createElement("strong");
    title.style.fontSize = "13px";
    title.textContent = f.title;

    const badge = document.createElement("span");
    badge.className = `badge ${f.status}`;
    badge.textContent = f.status;

    top.append(title, badge);

    const owasp = document.createElement("div");
    owasp.className = "owasp";
    owasp.textContent = f.owasp;

    const summary = document.createElement("p");
    summary.className = "summary";
    summary.textContent = f.summary;

    card.append(top, owasp, summary);

    if (f.details.length > 0) {
      const ul = document.createElement("ul");
      ul.className = "details";
      for (const item of f.details) {
        const li = document.createElement("li");
        li.textContent = item;
        ul.append(li);
      }
      card.append(ul);
    }

    if (f.fix && (f.status === "fail" || f.status === "warn")) {
      const fixEl = document.createElement("p");
      fixEl.className = "fix";
      const fixLabel = document.createElement("strong");
      fixLabel.textContent = "Fix: ";
      fixEl.append(fixLabel, document.createTextNode(f.fix));
      card.append(fixEl);
    }

    resultsEl.append(card);
  }
}

copyPromptBtn.addEventListener("click", async () => {
  if (!lastReport) return;
  const prompt = buildFixPrompt(lastReport);
  if (!prompt) {
    exportMsgEl.textContent = 'No fail/warn items. Tick "Include INFO" to export hardening notes.';
    return;
  }
  try {
    await navigator.clipboard.writeText(prompt);
    const count = getExportItems(lastReport).length;
    exportMsgEl.textContent = `Copied fix prompt (${count} item${count === 1 ? "" : "s"}).`;
  } catch {
    exportMsgEl.textContent = "Clipboard copy failed — try Download .md instead.";
  }
});

downloadMdBtn.addEventListener("click", () => {
  if (!lastReport) return;
  const md = buildMarkdownReport(lastReport);
  const host = new URL(lastReport.url).hostname.replace(/[^a-z0-9.-]/gi, "_");
  const date = lastReport.scannedAt.slice(0, 10);
  const blob = new Blob([md], { type: "text/markdown;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `site-guard-${host}-${date}.md`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  exportMsgEl.textContent = `Downloaded ${a.download}`;
});

scanBtn.addEventListener("click", async () => {
  resultsEl.replaceChildren();
  countsEl.classList.add("hidden");
  exportControlsEl.classList.add("hidden");
  exportMsgEl.textContent = "";
  lastReport = null;
  statusEl.textContent = "Scanning...";

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id || !/^https?:\/\//i.test(tab.url || "")) {
    statusEl.textContent = "Cannot scan this tab (open an http:// or https:// page).";
    return;
  }

  try {
    const results = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      files: ["rules.js", "scanner.js"],
    });
    const report = results?.[0]?.result;
    if (!report) {
      statusEl.textContent = "Scan returned no data.";
      return;
    }
    lastReport = report;
    statusEl.textContent = `Scanned ${new URL(report.url).hostname} (${report.findings.length} checks).`;
    renderCounts(report.findings);
    exportControlsEl.classList.remove("hidden");
    renderFindings(report);
  } catch (err) {
    statusEl.textContent = `Scan failed: ${err.message}`;
  }
});