/* Lux UI Helpers: Light/Dark/System Theme Engine, Clipboard, Keyboard Search, Live SSE */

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

  window.luxSetTheme = function (mode) {
    try { localStorage.setItem(STORAGE_KEY, mode); } catch (_) {}
    applyTheme(mode);
  };

  window.luxCopy = function (btn, targetId) {
    const el = document.getElementById(targetId);
    if (!el) return;
    const text = el.innerText || el.value || "";
    navigator.clipboard.writeText(text.trim()).then(() => {
      const orig = btn.textContent;
      btn.textContent = "Copied!";
      setTimeout(() => { btn.textContent = orig; }, 1600);
    });
  };

  window.luxApplyPreset = function (presetKey, hex) {
    const presetInput = document.getElementById("branding_theme_preset");
    const colorInput = document.getElementById("branding_accent_color");
    if (presetInput) presetInput.value = presetKey;
    if (colorInput) colorInput.value = hex;
    document.documentElement.style.setProperty("--accent", hex);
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

    // Press "/" to focus fleet search bar
    document.addEventListener("keydown", (e) => {
      if (e.key === "/" && !["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement.tagName)) {
        const search = document.getElementById("fleet-search");
        if (search) {
          e.preventDefault();
          search.focus();
        }
      }
    });
  });
})();
