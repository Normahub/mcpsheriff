import { SAMPLES } from "./samples.js";
import { scanSingleDocument, scanWorkspaceDocuments } from "./engine.js";

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "className") {
      node.className = String(v);
    } else if (k === "textContent") {
      node.textContent = String(v);
    } else if (k === "href") {
      const safeHref = String(v);
      if (safeHref.startsWith("https://") || safeHref.startsWith("../") || safeHref.startsWith("./")) {
        node.setAttribute("href", safeHref);
      }
    } else {
      node.setAttribute(k, String(v));
    }
  }
  for (const child of children) {
    if (child === null || child === undefined) continue;
    if (typeof child === "string") {
      node.appendChild(document.createTextNode(child));
    } else {
      node.appendChild(child);
    }
  }
  return node;
}

function gradeBadgeClass(grade) {
  if (grade === "A+" || grade === "A") return "tag-pass";
  if (grade === "B" || grade === "C") return "tag-warn";
  if (grade === "N/A") return "tag-muted";
  return "tag-fail";
}

function sevBadgeClass(sev) {
  if (sev === "critical" || sev === "high") return "tag-fail";
  if (sev === "medium") return "tag-warn";
  return "tag-muted";
}

(function init() {
  const state = {
    mode: "auto",
    filename: ".mcp.json",
    workspaceDocs: [],
    activeSampleId: SAMPLES[0].id,
  };

  const root = document.documentElement;
  const themeBtn = document.getElementById("theme-btn");
  const modeTabs = document.getElementById("mode-tabs");
  const presetBar = document.getElementById("preset-bar");
  const presetDesc = document.getElementById("preset-desc");
  const filenameInput = document.getElementById("filename-input");
  const editor = document.getElementById("input-editor");
  const filePicker = document.getElementById("file-picker");
  const dropzone = document.getElementById("dropzone");
  const multiList = document.getElementById("multi-file-list");
  const clearMultiBtn = document.getElementById("clear-multi-btn");
  const scoreVal = document.getElementById("score-val");
  const gradePill = document.getElementById("grade-pill");
  const verdictPill = document.getElementById("verdict-pill");
  const modeDetected = document.getElementById("mode-detected");
  const summaryStats = document.getElementById("summary-stats");
  const findingsList = document.getElementById("findings-list");
  const fixSection = document.getElementById("fix-section");
  const fixActionsList = document.getElementById("fix-actions");
  const fixDiffBox = document.getElementById("fix-diff");
  const fixEnvBox = document.getElementById("fix-env");
  const copyFixBtn = document.getElementById("copy-fix-btn");
  const copyCliBtn = document.getElementById("copy-cli-btn");
  const copyCliState = document.getElementById("copy-cli-state");

  let latestFixedText = "";

  function applyTheme(next) {
    root.setAttribute("data-theme", next);
    themeBtn.textContent = next === "dark" ? "Light theme" : "Dark theme";
    try {
      window.localStorage.setItem("mcpsheriff-theme", next);
    } catch (_) {
      // Storage unavailable in hardened privacy contexts; ignore safely.
    }
  }

  let savedTheme = "";
  try {
    savedTheme = window.localStorage.getItem("mcpsheriff-theme") || "";
  } catch (_) {
    savedTheme = "";
  }
  applyTheme(savedTheme === "light" ? "light" : "dark");

  themeBtn.addEventListener("click", () => {
    applyTheme(root.getAttribute("data-theme") === "dark" ? "light" : "dark");
  });

  function renderPresets() {
    presetBar.replaceChildren();
    for (const s of SAMPLES) {
      const btn = el(
        "button",
        {
          type: "button",
          className: `btn preset-btn${state.activeSampleId === s.id ? " active" : ""}`,
          "data-sample-id": s.id,
          textContent: s.label,
        },
        [],
      );
      btn.addEventListener("click", () => {
        state.workspaceDocs = [];
        state.activeSampleId = s.id;
        state.mode = s.mode;
        state.filename = s.filename;
        filenameInput.value = s.filename;
        editor.value = s.content;
        presetDesc.textContent = s.description;
        syncModeButtons();
        renderPresets();
        runScan();
      });
      presetBar.appendChild(btn);
    }
  }

  function syncModeButtons() {
    modeTabs.querySelectorAll("button[data-mode]").forEach((btn) => {
      const active = btn.getAttribute("data-mode") === state.mode;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
  }

  modeTabs.querySelectorAll("button[data-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.mode = btn.getAttribute("data-mode") || "auto";
      syncModeButtons();
      runScan();
    });
  });

  function renderMultiFilesBar() {
    multiList.replaceChildren();
    if (!state.workspaceDocs.length) {
      clearMultiBtn.classList.add("hidden");
      return;
    }
    clearMultiBtn.classList.remove("hidden");
    for (const doc of state.workspaceDocs) {
      multiList.appendChild(
        el("span", {
          className: "tag tag-muted",
          textContent: `${doc.filename} (${doc.content.length} B)`,
        }),
      );
    }
  }

  function renderFindings(report) {
    scoreVal.textContent = report.hasTargets ? `${report.score}/100` : "—";
    gradePill.className = `tag ${gradeBadgeClass(report.grade)}`;
    gradePill.textContent = report.hasTargets ? `Grade ${report.grade}` : "Grade N/A";
    verdictPill.className = `tag ${
      report.verdict === "PASS" ? "tag-pass" : report.verdict === "FAIL" ? "tag-fail" : "tag-muted"
    }`;
    verdictPill.textContent = `VERDICT: ${report.verdict}`;

    const modeLabel = Array.isArray(report.modes)
      ? report.modes.join(" + ")
      : report.mode;
    modeDetected.textContent = report.hasTargets
      ? `Evaluated locally as: ${modeLabel}${state.workspaceDocs.length ? ` (${state.workspaceDocs.length} staged files)` : ""}`
      : "Paste a config JSON, SKILL.md / AGENTS.md / .mdc, or .claude/settings.json above.";

    const crit = report.findings.filter((f) => f.severity === "critical").length;
    const high = report.findings.filter((f) => f.severity === "high").length;
    const med = report.findings.filter((f) => f.severity === "medium").length;
    const low = report.findings.filter((f) => f.severity === "low").length;
    summaryStats.textContent = `${report.findings.length} finding(s): ${crit} critical · ${high} high · ${med} medium · ${low} low · 0 bytes uploaded`;

    findingsList.replaceChildren();
    if (!report.hasTargets) {
      findingsList.appendChild(
        el("div", { className: "empty-state", textContent: "No input provided yet." }),
      );
    } else if (!report.findings.length) {
      findingsList.appendChild(
        el("div", { className: "clean-banner" }, [
          el("strong", { textContent: "0 static findings — Clean configuration." }),
          el("p", {
            className: "muted-small",
            textContent:
              "All applicable browser-level static rules passed with zero false positives. Run `uvx mcpsheriff scan` locally to also evaluate live servers, OAuth 2.1, OSV CVEs, and SHA-256 lockfiles.",
          }),
        ]),
      );
    } else {
      for (const f of report.findings) {
        const chips = [];
        for (const ow of f.owasp_mcp || []) {
          chips.push(el("span", { className: "tag tag-muted", textContent: ow }));
        }
        for (const at of f.mitre_atlas || []) {
          chips.push(el("span", { className: "tag tag-muted", textContent: at }));
        }
        for (const cw of f.cwe || []) {
          chips.push(el("span", { className: "tag tag-muted", textContent: cw }));
        }

        const header = el("div", { className: "finding-head" }, [
          el("div", { className: "finding-id-row" }, [
            el("span", { className: `tag ${sevBadgeClass(f.severity)}`, textContent: f.severity.toUpperCase() }),
            el("a", {
              className: "mono rule-link",
              href: f.help_uri,
              target: "_blank",
              rel: "noopener",
              textContent: f.rule_id,
            }),
            el("span", { className: "mono muted-small", textContent: f.name }),
          ]),
          el("span", {
            className: "mono muted-small",
            textContent: `${f.file_path || ".mcp.json"}:${f.line || 1} · ${f.target}`,
          }),
        ]);

        const card = el("article", { className: "finding-card" }, [
          header,
          el("p", { className: "finding-msg", textContent: f.message }),
          el("p", { className: "finding-fix", textContent: `Remediation: ${f.remediation}` }),
          el("div", { className: "tag-row" }, chips),
        ]);
        findingsList.appendChild(card);
      }
    }

    const preview = Array.isArray(report.fixPreviews)
      ? report.fixPreviews[0]
      : report.fixPreview;
    if (preview && preview.changed) {
      latestFixedText = preview.fixedText;
      fixSection.classList.remove("hidden");
      fixActionsList.replaceChildren();
      for (const act of preview.actions) {
        fixActionsList.appendChild(
          el("li", {
            textContent: `[${act.rule_id}] ${act.server}: ${act.description}`,
          }),
        );
      }
      fixDiffBox.replaceChildren();
      for (const dl of preview.diffLines) {
        const cls =
          dl.type === "del" ? "diff-del" : dl.type === "add" ? "diff-add" : "diff-ctx";
        fixDiffBox.appendChild(el("div", { className: cls, textContent: dl.text }));
      }
      if (preview.envSnippet) {
        fixEnvBox.classList.remove("hidden");
        fixEnvBox.textContent = `# .env.example\n${preview.envSnippet}`;
      } else {
        fixEnvBox.classList.add("hidden");
      }
    } else {
      latestFixedText = "";
      fixSection.classList.add("hidden");
    }
  }

  function runScan() {
    renderMultiFilesBar();
    let report;
    if (state.workspaceDocs.length > 0) {
      report = scanWorkspaceDocuments(state.workspaceDocs);
    } else {
      report = scanSingleDocument({
        filename: filenameInput.value.trim(),
        content: editor.value,
        mode: state.mode,
      });
    }
    renderFindings(report);
  }

  async function ingestFileList(fileList) {
    const files = [...(fileList || [])].slice(0, 12);
    if (!files.length) return;
    if (files.length === 1) {
      const f = files[0];
      const txt = await f.text();
      state.workspaceDocs = [];
      state.activeSampleId = "";
      state.mode = "auto";
      filenameInput.value = f.name;
      editor.value = txt;
      presetDesc.textContent = `Loaded local file '${f.name}' directly in browser memory (0 bytes uploaded).`;
      syncModeButtons();
      renderPresets();
      runScan();
      return;
    }
    const staged = [];
    for (const f of files) {
      const txt = await f.text();
      staged.push({ filename: f.name, content: txt, mode: "auto" });
    }
    state.workspaceDocs = staged;
    state.activeSampleId = "";
    presetDesc.textContent = `Multi-config workspace mode (${staged.length} files staged locally — includes MCP-CFG-005 duplicate server checks).`;
    renderPresets();
    runScan();
  }

  editor.addEventListener("input", () => {
    state.workspaceDocs = [];
    state.activeSampleId = "";
    renderPresets();
    runScan();
  });
  filenameInput.addEventListener("input", () => {
    state.workspaceDocs = [];
    runScan();
  });

  clearMultiBtn.addEventListener("click", () => {
    state.workspaceDocs = [];
    runScan();
  });

  filePicker.addEventListener("change", (ev) => {
    ingestFileList(ev.target.files);
    filePicker.value = "";
  });

  dropzone.addEventListener("dragover", (ev) => {
    ev.preventDefault();
    dropzone.classList.add("drag-over");
  });
  dropzone.addEventListener("dragleave", () => {
    dropzone.classList.remove("drag-over");
  });
  dropzone.addEventListener("drop", (ev) => {
    ev.preventDefault();
    dropzone.classList.remove("drag-over");
    ingestFileList(ev.dataTransfer?.files);
  });

  copyFixBtn.addEventListener("click", () => {
    if (!latestFixedText) return;
    navigator.clipboard?.writeText(latestFixedText);
    copyFixBtn.textContent = "Copied fixed JSON";
    setTimeout(() => {
      copyFixBtn.textContent = "Copy Fixed JSON";
    }, 1500);
  });

  copyCliBtn.addEventListener("click", () => {
    navigator.clipboard?.writeText("uvx mcpsheriff scan --compliance owasp-mcp");
    copyCliState.textContent = "Copied";
    setTimeout(() => {
      copyCliState.textContent = "Copy";
    }, 1500);
  });

  const first = SAMPLES[0];
  state.mode = first.mode;
  filenameInput.value = first.filename;
  editor.value = first.content;
  presetDesc.textContent = first.description;
  syncModeButtons();
  renderPresets();
  runScan();
})();
