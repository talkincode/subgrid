"use strict";

(() => {
  const themeKey = "subgrid.console.theme";
  const root = document.documentElement;
  const toggle = document.querySelector("[data-theme-toggle]");

  function applyTheme(value) {
    if (value === "light" || value === "dark") {
      root.setAttribute("data-theme", value);
    } else {
      root.removeAttribute("data-theme");
    }
    try {
      localStorage.setItem(themeKey, value);
    } catch {
      // Storage may be disabled; keep the theme active for this page view.
    }
  }

  try {
    const saved = localStorage.getItem(themeKey);
    if (saved === "light" || saved === "dark") {
      root.setAttribute("data-theme", saved);
    }
  } catch {
    // Ignore storage errors.
  }

  if (toggle) {
    toggle.addEventListener("click", () => {
      const current = root.getAttribute("data-theme");
      if (current === "dark") applyTheme("light");
      else if (current === "light") applyTheme("system");
      else applyTheme("dark");
    });
  }
})();
