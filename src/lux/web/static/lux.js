/* Lux UI Helpers: Light/Dark/System Theme Engine, Clipboard (HTTP+HTTPS), Confirmations, Live Preview */

(function () {
  const STORAGE_KEY = "lux-theme-mode";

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
      btn.classList.toggle("active", btn.getAttribute("data-set-theme") === mode);
    });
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

  function fallbackCopyText(text) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    ta.style.left = "-9999px";
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (_) {
      ok = false;
    }
    document.body.removeChild(ta);
    return ok;
  }

  window.luxSetTheme = function (mode) {
    try { localStorage.setItem(STORAGE_KEY, mode); } catch (_) {}
    applyTheme(mode);
  };

  window.luxCopy = function (btn, targetId) {
    const el = document.getElementById(targetId);
    if (!el) return;
    const text = (el.innerText || el.value || "").trim();
    const showFeedback = (label) => {
      const orig = btn.textContent;
      btn.textContent = label;
      setTimeout(() => { btn.textContent = orig; }, 1600);
    };

    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text)
        .then(() => showFeedback("Copied!"))
        .catch(() => showFeedback(fallbackCopyText(text) ? "Copied!" : "Copy failed"));
    } else {
      showFeedback(fallbackCopyText(text) ? "Copied!" : "Copy failed");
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

  document.addEventListener("DOMContentLoaded", () => {
    const defaultMode = document.documentElement.getAttribute("data-default-theme") || "system";
    let saved = defaultMode;
    try { saved = localStorage.getItem(STORAGE_KEY) || defaultMode; } catch (_) {}
    applyTheme(saved);

    if (window.matchMedia) {
      window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => {
        const cur = document.documentElement.getAttribute("data-theme-mode") || defaultMode;
        if (cur === "system") applyTheme("system");
      });
    }

    // Safe delegated confirmation handler (avoids inline JS string injection / apostrophe errors)
    document.addEventListener("submit", (e) => {
      const form = e.target;
      if (form && form.matches && form.matches("form[data-confirm]")) {
        const msg = form.getAttribute("data-confirm") || "Are you sure?";
        if (!window.confirm(msg)) {
          e.preventDefault();
        }
      }
    });

    // Press "/" to focus search bar, or Ctrl+K / Cmd+K for global Command Palette
    document.addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        window.luxOpenPalette();
        return;
      }
      if (e.key === "/" && !["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement.tagName)) {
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

  window.luxSubmitBulk = function (actionName) {
    const form = document.getElementById("bulk-action-form");
    const actInput = document.getElementById("bulk-action-input");
    if (!form || !actInput) return;
    if (actionName === "delete" && !window.confirm("Delete all selected hosts? This cannot be undone.")) {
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
})();
