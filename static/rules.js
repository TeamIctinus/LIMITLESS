/* =========================================================================
   LIMITLESS Rules Engine - dashboard tab client
   - lists project_rules.json through /api/rules
   - create / edit / delete rules against the same REST API
   - validation stays in rules_engine.py; this client only mirrors required
     fields so the form feels immediate
   ========================================================================= */

(() => {
  "use strict";

  const CONFIG = window.LIMITLESS_CONFIG || {};
  const API = CONFIG.rules_url || "/api/rules";
  const $ = (id) => document.getElementById(id);

  const els = {
    view: $("view-rules"),
    table: null,
    body: $("rules-body"),
    count: $("rules-count"),
    empty: $("rules-empty"),
    status: $("rules-status"),
    refresh: $("btn-rules-refresh"),
    add: $("btn-rule-add"),
    emptyAdd: $("btn-rules-empty-add"),
    modal: $("rule-modal"),
    modalTitle: $("rule-modal-title"),
    modalSub: $("rule-modal-sub"),
    form: $("rule-form"),
    editing: $("rule-editing"),
    id: $("rule-id"),
    action: $("rule-action"),
    target: $("rule-target"),
    decision: $("rule-decision"),
    risk: $("rule-risk"),
    project: $("rule-project"),
    agent: $("rule-agent"),
    keywords: $("rule-keywords"),
    reason: $("rule-reason"),
    error: $("rule-form-error"),
    save: $("btn-rule-save"),
    cancel: $("btn-rule-cancel"),
    close: $("btn-rule-close"),
  };

  if (!els.view || !els.form) return;

  if (els.view.querySelector) {
    els.table = els.view.querySelector(".rules-table");
  }

  const state = {
    rules: [],
    editing: null,
    loaded: false,
    loading: false,
    statusTimer: null,
  };

  /* ---------------------------------------------------------------------
     Helpers
     --------------------------------------------------------------------- */

  function esc(value) {
    return String(value == null ? "" : value).replace(/[&<>"']/g, (ch) => {
      switch (ch) {
        case "&": return "&amp;";
        case "<": return "&lt;";
        case ">": return "&gt;";
        case '"': return "&quot;";
        default: return "&#39;";
      }
    });
  }

  function setStatus(message, kind = "info") {
    if (!els.status) return;

    els.status.textContent = message || "";
    els.status.className = message
      ? `rules-status show ${kind}`
      : "rules-status";

    clearTimeout(state.statusTimer);
    if (message) {
      state.statusTimer = setTimeout(() => {
        els.status.textContent = "";
        els.status.className = "rules-status";
      }, 4500);
    }
  }

  async function apiRequest(url, options = {}) {
    const response = await fetch(url, {
      cache: "no-store",
      ...options,
    });

    let data = null;
    try {
      data = await response.json();
    } catch (ignored) {
      data = null;
    }

    if (!response.ok) {
      const message = data && data.error
        ? data.error
        : `Request failed (HTTP ${response.status})`;
      throw new Error(message);
    }

    return data || {};
  }

  function shortPath(value, max = 30) {
    const text = String(value || "");
    if (text.length <= max) return text;
    return `…${text.slice(text.length - (max - 1))}`;
  }

  function scopeHtml(rule) {
    const bits = [];

    if (rule.project_directory) {
      bits.push(
        `<span class="scope-item" title="${esc(rule.project_directory)}">project: ${esc(shortPath(rule.project_directory))}</span>`
      );
    }
    if (rule.agent_id) {
      bits.push(
        `<span class="scope-item" title="${esc(rule.agent_id)}">agent: ${esc(rule.agent_id)}</span>`
      );
    }
    if (Array.isArray(rule.task_keywords) && rule.task_keywords.length) {
      bits.push(
        `<span class="scope-item" title="${esc(rule.task_keywords.join(", "))}">task: ${esc(rule.task_keywords.join(", "))}</span>`
      );
    }

    return bits.length
      ? bits.join("")
      : '<span class="scope-item all">all projects · all agents</span>';
  }

  function rowHtml(rule) {
    const decision = String(rule.decision || "").toUpperCase();
    const decisionClass = decision === "ALLOW" ? "allow" : "block";
    const risk = String(rule.risk || "LOW").toUpperCase();

    return `<tr data-rule-id="${esc(rule.id)}" tabindex="0" title="Double-click to edit ${esc(rule.id)}">
      <td><code class="rule-id">${esc(rule.id)}</code></td>
      <td><span class="rule-action">${esc(rule.action)}</span></td>
      <td class="rule-target" title="${esc(rule.target_pattern)}"><code>${esc(rule.target_pattern)}</code></td>
      <td><span class="badge ${decisionClass}">${esc(decision)}</span></td>
      <td><span class="badge ${esc(risk)}">${esc(risk)}</span></td>
      <td class="rule-scope">${scopeHtml(rule)}</td>
      <td class="rule-reason" title="${esc(rule.reason)}">${esc(rule.reason)}</td>
      <td class="rule-actions">
        <button type="button" class="btn small ghost" data-rule-edit="${esc(rule.id)}">Edit</button>
        <button type="button" class="btn small ghost danger" data-rule-delete="${esc(rule.id)}">Delete</button>
      </td>
    </tr>`;
  }

  function render() {
    if (els.count) {
      const total = state.rules.length;
      els.count.textContent = `${total} rule${total === 1 ? "" : "s"}`;
    }

    if (els.body) {
      els.body.innerHTML = state.rules.map(rowHtml).join("");
    }

    const empty = state.rules.length === 0;
    if (els.empty) els.empty.hidden = !empty;
    if (els.table) els.table.hidden = empty;
  }

  async function loadRules({ quiet = false } = {}) {
    if (state.loading) return;

    state.loading = true;

    if (!quiet) setStatus("Loading rules from project_rules.json…", "info");

    try {
      const data = await apiRequest(API);
      state.rules = Array.isArray(data.rules) ? data.rules : [];
      state.loaded = true;
      render();

      if (!quiet) {
        setStatus(
          state.rules.length
            ? `Loaded ${state.rules.length} rule${state.rules.length === 1 ? "" : "s"}.`
            : "No project rules yet; the default policy is active.",
          "ok"
        );
      }
    } catch (error) {
      setStatus(`Could not load rules: ${error.message}`, "error");
    } finally {
      state.loading = false;
    }
  }

  /* ---------------------------------------------------------------------
     Modal
     --------------------------------------------------------------------- */

  function findRule(id) {
    return state.rules.find((rule) => String(rule.id) === String(id)) || null;
  }

  function showFormError(message) {
    if (!els.error) return;
    els.error.textContent = message || "";
    els.error.hidden = !message;
  }

  function openModal(rule = null) {
    state.editing = rule ? String(rule.id) : null;

    els.modalTitle.textContent = rule ? "Edit rule" : "Add rule";
    els.modalSub.textContent = rule
      ? `Editing ${rule.id}. The rule ID cannot be changed.`
      : "Create a project-scoped decision for the rules engine.";

    els.editing.value = state.editing || "";
    els.id.value = rule ? rule.id : "";
    els.id.disabled = Boolean(rule);
    els.action.value = rule ? String(rule.action || "READ").toUpperCase() : "READ";
    els.target.value = rule ? rule.target_pattern || "" : "";
    els.decision.value = rule ? String(rule.decision || "BLOCK").toUpperCase() : "BLOCK";
    els.risk.value = rule ? String(rule.risk || "LOW").toUpperCase() : "LOW";
    els.project.value = rule && rule.project_directory ? rule.project_directory : "";
    els.agent.value = rule && rule.agent_id ? rule.agent_id : "";
    els.keywords.value = rule && Array.isArray(rule.task_keywords)
      ? rule.task_keywords.join(", ")
      : "";
    els.reason.value = rule ? rule.reason || "" : "";

    showFormError("");
    els.modal.hidden = false;
    document.body.classList.add("modal-open");

    requestAnimationFrame(() => {
      if (rule) els.target.focus();
      else els.id.focus();
    });
  }

  function closeModal() {
    state.editing = null;
    els.modal.hidden = true;
    document.body.classList.remove("modal-open");
    showFormError("");
    els.save.disabled = false;
    els.save.textContent = "Save rule";
  }

  function formPayload() {
    const keywords = els.keywords.value
      .split(",")
      .map((value) => value.trim())
      .filter(Boolean);

    return {
      id: els.id.value.trim(),
      action: els.action.value,
      target_pattern: els.target.value.trim(),
      decision: els.decision.value,
      risk: els.risk.value,
      project_directory: els.project.value.trim() || null,
      agent_id: els.agent.value.trim() || null,
      task_keywords: keywords,
      reason: els.reason.value.trim(),
    };
  }

  async function submitForm(event) {
    event.preventDefault();
    showFormError("");

    const payload = formPayload();

    if (!payload.id || !payload.target_pattern || !payload.reason) {
      showFormError("Rule ID, target pattern and reason are required.");
      return;
    }

    const editing = state.editing;
    const url = editing ? `${API}/${encodeURIComponent(editing)}` : API;

    els.save.disabled = true;
    els.save.textContent = "Saving…";

    try {
      await apiRequest(url, {
        method: editing ? "PUT" : "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });

      closeModal();
      await loadRules({ quiet: true });
      setStatus(editing ? `Rule "${editing}" updated.` : `Rule "${payload.id}" created.`, "ok");
    } catch (error) {
      showFormError(error.message);
      els.save.disabled = false;
      els.save.textContent = "Save rule";
    }
  }

  async function deleteRule(id) {
    const rule = findRule(id);
    const label = rule ? rule.id : id;

    if (!window.confirm(`Delete rule "${label}"?\n\nThe next matching request will fall back to the default policy or another rule.`)) {
      return;
    }

    try {
      await apiRequest(`${API}/${encodeURIComponent(id)}`, { method: "DELETE" });
      await loadRules({ quiet: true });
      setStatus(`Rule "${label}" deleted.`, "ok");
    } catch (error) {
      setStatus(`Could not delete rule: ${error.message}`, "error");
    }
  }

  /* ---------------------------------------------------------------------
     Wiring
     --------------------------------------------------------------------- */

  if (els.refresh) {
    els.refresh.addEventListener("click", () => loadRules());
  }

  if (els.add) {
    els.add.addEventListener("click", () => openModal());
  }

  if (els.emptyAdd) {
    els.emptyAdd.addEventListener("click", () => openModal());
  }

  if (els.close) els.close.addEventListener("click", closeModal);
  if (els.cancel) els.cancel.addEventListener("click", closeModal);

  if (els.modal) {
    els.modal.addEventListener("click", (event) => {
      if (event.target.closest("[data-rule-close]")) closeModal();
    });
  }

  if (els.body) {
    els.body.addEventListener("click", (event) => {
      const edit = event.target.closest("[data-rule-edit]");
      if (edit) {
        const rule = findRule(edit.dataset.ruleEdit);
        if (rule) openModal(rule);
        return;
      }

      const remove = event.target.closest("[data-rule-delete]");
      if (remove) deleteRule(remove.dataset.ruleDelete);
    });

    els.body.addEventListener("dblclick", (event) => {
      const row = event.target.closest("[data-rule-id]");
      if (!row || event.target.closest("button")) return;
      const rule = findRule(row.dataset.ruleId);
      if (rule) openModal(rule);
    });

    els.body.addEventListener("keydown", (event) => {
      if (event.key !== "Enter" || event.target.closest("button")) return;
      const row = event.target.closest("[data-rule-id]");
      if (!row) return;
      const rule = findRule(row.dataset.ruleId);
      if (rule) {
        event.preventDefault();
        openModal(rule);
      }
    });
  }

  els.form.addEventListener("submit", submitForm);

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !els.modal.hidden) {
      event.stopPropagation();
      closeModal();
    }
  });

  /* ---------------------------------------------------------------------
     Public hook used by dashboard.js when the Rules tab is selected
     --------------------------------------------------------------------- */

  window.LIMITLESS_RULES = {
    activate() {
      if (!state.loaded) loadRules();
      else render();
    },
    reload() {
      return loadRules();
    },
    close: closeModal,
  };
})();
