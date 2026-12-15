/* Lux UI Helpers: Theme, Display View Switcher, Drawer, Workspace Tabs, Action Menus & Command Palette */

(function () {
  const THEME_KEY = "lux-theme-mode";
  const DISPLAY_KEY = "lux-display-mode";

  function resolveTheme(mode) {
    if (mode === "light" || mode === "dark") return mode;
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches
      ? "dark"
      : "light";
  }

  function applyTheme(mode) {
    const resolved = resolveTheme(mode);
    document.documentElement.setAttribute("data-theme", resolved);
    document.documentElement.setAttribute("data-theme-mode", mode);
    document.querySelectorAll("[data-set-theme]").forEach((btn) => {
      btn.classList.toggle("active", btn.getAttribute("data-set-theme") === resolved);
    });
  }

  function resolveViewport(mode) {
    if (mode === "phone") mode = "mobile";
    if (mode === "desktop" || mode === "mobile") return mode;
    const w = window.innerWidth || 1280;
    return w <= 768 ? "mobile" : "desktop";
  }

  function applyDisplayMode(mode) {
    if (mode === "phone") mode = "mobile";
    if (!["auto", "desktop", "mobile"].includes(mode)) mode = "auto";
    const vp = resolveViewport(mode);
    document.documentElement.setAttribute("data-display-mode", mode);
    document.documentElement.setAttribute("data-viewport", vp);
    document.querySelectorAll("[data-set-display]").forEach((btn) => {
      btn.classList.toggle("active", btn.getAttribute("data-set-display") === vp);
    });
    if (vp === "desktop") {
      window.luxCloseDrawer();
    }
  }

  function hexToRgb(hex) {
    const clean = hex.replace("#", "");
    return [
      parseInt(clean.slice(0, 2), 16),
      parseInt(clean.slice(2, 4), 16),
      parseInt(clean.slice(4, 6), 16),
    ];
  }

  function darkenHex(hex, factor) {
    const [r, g, b] = hexToRgb(hex).map((v) => Math.max(0, Math.floor(v * factor)));
    return "#" + [r, g, b].map((v) => v.toString(16).padStart(2, "0")).join("");
  }

  function fallbackCopyText(text, container) {
    const host = container || document.body;
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    ta.style.left = "-9999px";
    ta.style.top = "0";
    host.appendChild(ta);
    ta.focus();
    ta.select();
    try { ta.setSelectionRange(0, text.length); } catch (_) {}
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (_) {
      ok = false;
    }
    host.removeChild(ta);
    return ok;
  }

  window.luxSetTheme = function (mode) {
    try { localStorage.setItem(THEME_KEY, mode); } catch (_) {}
    applyTheme(mode);
  };

  window.luxSetDisplayMode = function (mode) {
    try { localStorage.setItem(DISPLAY_KEY, mode); } catch (_) {}
    applyDisplayMode(mode);
    window.luxCloseDrawer();
  };

  window.luxOpenDrawer = function () {
    const sb = document.getElementById("app-sidebar");
    const bd = document.getElementById("drawer-backdrop");
    if (sb) sb.classList.add("open");
    if (bd) bd.classList.add("open");
  };

  window.luxCloseDrawer = function () {
    const sb = document.getElementById("app-sidebar");
    const bd = document.getElementById("drawer-backdrop");
    if (sb) sb.classList.remove("open");
    if (bd) bd.classList.remove("open");
  };

  window.luxCopy = function (btn, targetId) {
    const el = document.getElementById(targetId);
    if (!el) return;
    const text = (el.textContent || el.value || "").trim();
    const dlg = btn && btn.closest ? btn.closest("dialog") : null;
    const showFeedback = (label) => {
      if (!btn.dataset.origLabel) btn.dataset.origLabel = btn.textContent;
      if (btn.dataset.copyTimer) clearTimeout(Number(btn.dataset.copyTimer));
      btn.textContent = label;
      btn.dataset.copyTimer = String(setTimeout(() => {
        btn.textContent = btn.dataset.origLabel || "Copy";
        delete btn.dataset.copyTimer;
      }, 1600));
    };

    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text)
        .then(() => showFeedback("Copied!"))
        .catch(() => showFeedback(fallbackCopyText(text, dlg) ? "Copied!" : "Copy failed"));
    } else {
      showFeedback(fallbackCopyText(text, dlg) ? "Copied!" : "Copy failed");
    }
  };

  window.luxToggleSudo = function (cb, targetId) {
    const el = document.getElementById(targetId);
    if (!el) return;
    const next = cb && cb.checked ? el.dataset.cmdNosudo : el.dataset.cmdSudo;
    if (typeof next === "string" && next.length) {
      el.textContent = next;
    }
  };

  window.luxApplyPreset = function (presetKey, hex) {
    const presetInput = document.getElementById("branding_theme_preset");
    const colorInput = document.getElementById("branding_accent_color");
    if (presetInput) presetInput.value = presetKey;
    if (colorInput) colorInput.value = hex;
    if (/^#[0-9a-fA-F]{6}$/.test(hex)) {
      const [r, g, b] = hexToRgb(hex);
      const lum = (0.299 * r + 0.587 * g + 0.114 * b) / 255;
      const fg = lum > 0.62 ? "#09090b" : "#ffffff";
      const root = document.documentElement.style;
      root.setProperty("--accent", hex);
      root.setProperty("--accent-hover", darkenHex(hex, 0.88));
      root.setProperty("--accent-fg", fg);
      root.setProperty("--accent-rgb", `${r}, ${g}, ${b}`);
    }
  };

  // ---- Client-Side Workspace Tabs (with URL hash persistence) ----
  window.luxSelectTab = function (group, tabId, pushHash) {
    document.querySelectorAll('[data-tab-group="' + group + '"]').forEach((btn) => {
      const active = btn.getAttribute("data-tab-target") === tabId;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll('[data-panel-group="' + group + '"]').forEach((panel) => {
      panel.classList.toggle("active", panel.id === tabId);
    });
    if (pushHash !== false && window.history && window.history.replaceState) {
      try { window.history.replaceState(null, "", "#" + tabId); } catch (_) {}
    }
  };

  function initWorkspaceTabs() {
    const hash = (window.location.hash || "").replace(/^#/, "");
    const groups = new Set();
    document.querySelectorAll("[data-tab-group]").forEach((b) => groups.add(b.getAttribute("data-tab-group")));
    groups.forEach((group) => {
      const btns = Array.from(document.querySelectorAll('[data-tab-group="' + group + '"]'));
      if (!btns.length) return;
      const match = hash && btns.find((b) => b.getAttribute("data-tab-target") === hash);
      const serverActive = btns.find((b) => b.classList.contains("active"));
      const initial = match ? hash : (serverActive || btns[0]).getAttribute("data-tab-target");
      window.luxSelectTab(group, initial, false);
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    const defaultMode = document.documentElement.getAttribute("data-default-theme") || "system";
    let savedTheme = defaultMode;
    try { savedTheme = localStorage.getItem(THEME_KEY) || defaultMode; } catch (_) {}
    applyTheme(savedTheme);

    let savedDisplay = "auto";
    try { savedDisplay = localStorage.getItem(DISPLAY_KEY) || "auto"; } catch (_) {}
    applyDisplayMode(savedDisplay);

    window.addEventListener("resize", () => {
      const cur = document.documentElement.getAttribute("data-display-mode") || "auto";
      if (cur === "auto") applyDisplayMode("auto");
    });

    if (window.matchMedia) {
      window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => {
        const cur = document.documentElement.getAttribute("data-theme-mode") || defaultMode;
        if (cur === "system") applyTheme("system");
      });
    }

    initWorkspaceTabs();

    // Clean ?ok= / ?err= from URL bar after display so refresh doesn't replay flash banners
    if (window.history && window.history.replaceState && /[?&](ok|err)=/.test(window.location.search)) {
      const url = new URL(window.location.href);
      url.searchParams.delete("ok");
      url.searchParams.delete("err");
      window.history.replaceState(null, "", url.pathname + (url.search ? url.search : "") + url.hash);
    }

    // Close open action menus on outside click
    document.addEventListener("click", (e) => {
      document.querySelectorAll("details.action-menu[open]").forEach((menu) => {
        if (!menu.contains(e.target)) menu.removeAttribute("open");
      });
    });

    // Safe delegated confirmation + GitHub-style hostname confirmation + in-page host action handler
    document.addEventListener("submit", (e) => {
      const form = e.target;
      if (!form || !form.matches) return;
      if (form.matches("form[data-confirm-hostname]") && form.dataset.luxTypeConfirmed !== "1") {
        e.preventDefault();
        window.luxOpenTypeConfirm(form);
        return;
      }
      if (form.dataset.luxTypeConfirmed === "1") {
        delete form.dataset.luxTypeConfirmed;
      } else if (form.matches("form[data-confirm]")) {
        const msg = form.getAttribute("data-confirm") || "Are you sure?";
        if (!window.confirm(msg)) {
          e.preventDefault();
          return;
        }
      }
      if (form.matches("form[data-host-action]") && typeof window.luxHandleHostActionSubmit === "function") {
        window.luxHandleHostActionSubmit(e, form);
      }
    });

    // Keyboard shortcuts: Ctrl/Cmd+K for Command Palette, "/" for search, ESC for drawer/menus
    document.addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        window.luxOpenPalette();
        return;
      }
      if (e.key === "Escape") {
        window.luxCloseDrawer();
        document.querySelectorAll("details.action-menu[open]").forEach((m) => m.removeAttribute("open"));
        return;
      }
      const ae = document.activeElement;
      const inEditable = !!(
        ae &&
        (["INPUT", "TEXTAREA", "SELECT"].includes(ae.tagName) || ae.isContentEditable)
      );
      if (e.key === "/" && !e.ctrlKey && !e.metaKey && !e.altKey && !inEditable) {
        const search = document.getElementById("fleet-search");
        if (search) {
          e.preventDefault();
          search.focus();
        }
      }
    });
  });

  // ---- Global Ctrl+K Command Palette ----
  let paletteTimer = null;
  let paletteItems = [];
  let paletteIndex = 0;

  function renderPaletteResults() {
    const box = document.getElementById("lux-palette-results");
    if (!box) return;
    if (!paletteItems.length) {
      box.innerHTML = '<div class="palette-empty">No matching assets, templates, runs, or settings.</div>';
      return;
    }
    box.innerHTML = "";
    paletteItems.forEach((item, idx) => {
      const a = document.createElement("a");
      a.href = item.url;
      a.className = "palette-row" + (idx === paletteIndex ? " active" : "");
      const left = document.createElement("div");
      const title = document.createElement("div");
      title.className = "palette-title";
      title.textContent = item.title;
      const sub = document.createElement("div");
      sub.className = "palette-sub";
      sub.textContent = item.sub || "";
      left.appendChild(title);
      left.appendChild(sub);
      const grp = document.createElement("span");
      grp.className = "badge badge-muted";
      grp.textContent = item.group || "";
      a.appendChild(left);
      a.appendChild(grp);
      box.appendChild(a);
    });
  }

  async function queryPalette(q) {
    try {
      const resp = await fetch("/search/palette?q=" + encodeURIComponent(q || ""));
      if (!resp.ok) return;
      const data = await resp.json();
      paletteItems = data.items || [];
      paletteIndex = 0;
      renderPaletteResults();
    } catch (_) {}
  }

  window.luxOpenPalette = function () {
    const dlg = document.getElementById("lux-palette");
    const inp = document.getElementById("lux-palette-input");
    if (!dlg || !inp) return;
    if (!dlg.open) dlg.showModal();
    inp.value = "";
    inp.focus();
    queryPalette("");
    if (!inp.dataset.bound) {
      inp.dataset.bound = "1";
      inp.addEventListener("input", () => {
        clearTimeout(paletteTimer);
        paletteTimer = setTimeout(() => queryPalette(inp.value), 120);
      });
      inp.addEventListener("keydown", (e) => {
        if (e.key === "ArrowDown") {
          e.preventDefault();
          paletteIndex = Math.min(paletteItems.length - 1, paletteIndex + 1);
          renderPaletteResults();
        } else if (e.key === "ArrowUp") {
          e.preventDefault();
          paletteIndex = Math.max(0, paletteIndex - 1);
          renderPaletteResults();
        } else if (e.key === "Enter" && paletteItems[paletteIndex]) {
          e.preventDefault();
          window.location.href = paletteItems[paletteIndex].url;
        }
      });
      dlg.addEventListener("click", (e) => {
        if (e.target === dlg) dlg.close();
      });
    }
  };

  // ---- Asset Inventory Bulk Selection ----
  window.luxToggleAllHosts = function (masterCb) {
    document.querySelectorAll(".host-select-cb").forEach((cb) => {
      cb.checked = !!masterCb.checked;
    });
    window.luxUpdateBulkBar();
  };

  window.luxUpdateBulkBar = function () {
    const checked = Array.from(document.querySelectorAll(".host-select-cb:checked"));
    const bar = document.getElementById("bulk-action-bar");
    const cnt = document.getElementById("bulk-count");
    if (cnt) cnt.textContent = String(checked.length);
    if (bar) bar.style.display = checked.length > 0 ? "flex" : "none";
  };

  let _ltcActiveForm = null;
  window.luxOpenTypeConfirm = function (form) {
    const dlg = document.getElementById("lux-type-confirm-modal");
    const expected = (form.getAttribute("data-confirm-hostname") || "").trim();
    if (!dlg || !expected) {
      form.dataset.luxTypeConfirmed = "1";
      form.requestSubmit();
      return;
    }
    _ltcActiveForm = form;
    const titleEl = document.getElementById("ltc-title");
    const descEl = document.getElementById("ltc-desc");
    const expEl = document.getElementById("ltc-expected");
    const inp = document.getElementById("ltc-input");
    const btn = document.getElementById("ltc-submit");
    if (titleEl) titleEl.textContent = form.getAttribute("data-confirm-title") || ("Confirm action on " + expected);
    if (descEl) descEl.textContent = form.getAttribute("data-confirm-desc") || ("This action affects " + expected + ". Type the exact hostname below to continue.");
    if (expEl) expEl.textContent = expected;
    if (btn) {
      btn.textContent = form.getAttribute("data-confirm-btn") || "Confirm";
      btn.disabled = true;
    }
    if (inp) {
      inp.value = "";
      inp.oninput = () => {
        if (btn) btn.disabled = (inp.value.trim() !== expected);
      };
      inp.onkeydown = (ev) => {
        if (ev.key === "Enter" && inp.value.trim() === expected) {
          ev.preventDefault();
          if (btn) btn.click();
        }
      };
    }
    if (btn) {
      btn.onclick = () => {
        if (!_ltcActiveForm) return;
        const targetForm = _ltcActiveForm;
        _ltcActiveForm = null;
        dlg.close();
        targetForm.dataset.luxTypeConfirmed = "1";
        targetForm.requestSubmit();
      };
    }
    if (!dlg.dataset.bound) {
      dlg.dataset.bound = "1";
      dlg.addEventListener("click", (ev) => { if (ev.target === dlg) dlg.close(); });
    }
    dlg.showModal();
    if (inp) setTimeout(() => inp.focus(), 20);
  };

  window.luxSubmitBulk = function (actionName) {
    const form = document.getElementById("bulk-action-form");
    const actInput = document.getElementById("bulk-action-input");
    if (!form || !actInput) return;
    const count = document.querySelectorAll(".host-select-cb:checked").length;
    if (actionName === "patch" && !window.confirm("Install pending OS updates on " + count + " selected host(s)?")) {
      return;
    }
    if (actionName === "delete" && !window.confirm("Delete all " + count + " selected host(s)? This cannot be undone.")) {
      return;
    }
    if (actionName === "reboot" && !window.confirm("Reboot all " + count + " selected host(s) now? Active sessions will be disconnected.")) {
      return;
    }
    actInput.value = actionName;
    form.submit();
  };

  // ---- Cron Preset Helper ----
  window.luxApplyCronPreset = function (targetId, expr) {
    const inp = document.getElementById(targetId);
    if (inp) inp.value = expr;
  };

  // ---- Mobile Collapsible Asset Inventory Rows ----
  window.luxToggleAssetRow = function (btnOrEl) {
    const row = btnOrEl.closest("tr.asset-row");
    if (!row) return;
    const expanded = row.classList.toggle("is-expanded");
    const btn = row.querySelector(".mobile-expand-btn");
    if (btn) btn.setAttribute("aria-expanded", expanded ? "true" : "false");
  };

  window.luxHandleAssetRowClick = function (event, td) {
    if (document.documentElement.getAttribute("data-viewport") !== "mobile") return;
    if (event.target.closest("a, button, input, select, form")) return;
    window.luxToggleAssetRow(td);
  };

  window.luxToggleAllAssetRows = function (btn) {
    const expand = btn.getAttribute("data-expanded") !== "1";
    document.querySelectorAll("table.mobile-collapsible tr.asset-row").forEach((row) => {
      row.classList.toggle("is-expanded", expand);
      const b = row.querySelector(".mobile-expand-btn");
      if (b) b.setAttribute("aria-expanded", expand ? "true" : "false");
    });
    btn.setAttribute("data-expanded", expand ? "1" : "0");
    btn.textContent = expand ? "Collapse All" : "Expand All";
  };
})();
