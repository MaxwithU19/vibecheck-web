(() => {
  const storageKey = "vibecheck-theme";
  const root = document.documentElement;
  const media = window.matchMedia("(prefers-color-scheme: dark)");

  const readPreference = () => {
    try {
      const stored = window.localStorage.getItem(storageKey);
      return stored === "dark" || stored === "light" ? stored : null;
    } catch {
      return null;
    }
  };

  const writePreference = (theme) => {
    try {
      window.localStorage.setItem(storageKey, theme);
    } catch {
      return;
    }
  };

  const syncControls = (theme) => {
    document.querySelectorAll("[data-theme-toggle]").forEach((button) => {
      button.setAttribute("aria-pressed", String(theme === "dark"));
      button.setAttribute(
        "aria-label",
        theme === "dark" ? "Switch to light theme" : "Switch to dark theme",
      );
      const label = button.querySelector("[data-theme-label]");
      if (label) {
        label.textContent = theme === "dark" ? "Dark" : "Light";
      }
    });
  };

  const applyTheme = (theme, persist) => {
    root.dataset.theme = theme;
    if (persist) {
      writePreference(theme);
    }
    syncControls(theme);
  };

  const initial = readPreference() || (media.matches ? "dark" : "light");
  applyTheme(initial, false);

  document.addEventListener("DOMContentLoaded", () => {
    syncControls(root.dataset.theme === "dark" ? "dark" : "light");
  });

  document.addEventListener("click", (event) => {
    const target = event.target;
    if (!(target instanceof Element)) {
      return;
    }
    const button = target.closest("[data-theme-toggle]");
    if (!button) {
      return;
    }
    const next = root.dataset.theme === "dark" ? "light" : "dark";
    applyTheme(next, true);
  });

  media.addEventListener("change", (event) => {
    if (readPreference() === null) {
      applyTheme(event.matches ? "dark" : "light", false);
    }
  });
})();
