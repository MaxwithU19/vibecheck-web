(() => {
  const form = document.querySelector("[data-scan-form]");
  if (!(form instanceof HTMLFormElement)) {
    return;
  }

  const input = form.querySelector("#repo-url");
  const error = form.querySelector("#repo-url-error");
  const ownerPattern = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;
  const repoPattern = /^[A-Za-z0-9._-]{1,100}$/;

  const showError = (message) => {
    if (!(error instanceof HTMLElement)) {
      return;
    }
    error.textContent = message;
    error.hidden = false;
    if (input instanceof HTMLInputElement) {
      input.setAttribute("aria-invalid", "true");
    }
  };

  const clearError = () => {
    if (!(error instanceof HTMLElement)) {
      return;
    }
    error.textContent = "";
    error.hidden = true;
    if (input instanceof HTMLInputElement) {
      input.removeAttribute("aria-invalid");
    }
  };

  const parseRepository = (rawValue) => {
    const raw = rawValue.trim();
    let parsed;
    try {
      parsed = new URL(raw);
    } catch {
      return null;
    }
    if (
      parsed.protocol !== "https:" ||
      parsed.host !== "github.com" ||
      parsed.port ||
      parsed.username ||
      parsed.password ||
      parsed.search ||
      parsed.hash ||
      raw.endsWith("/")
    ) {
      return null;
    }
    const segments = parsed.pathname.slice(1).split("/");
    if (segments.length !== 2) {
      return null;
    }
    const [owner, repo] = segments;
    if (
      !ownerPattern.test(owner) ||
      !repoPattern.test(repo) ||
      repo === "." ||
      repo === ".." ||
      repo.toLowerCase().endsWith(".git")
    ) {
      return null;
    }
    return { owner, repo };
  };

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    if (!(input instanceof HTMLInputElement)) {
      return;
    }
    const parsed = parseRepository(input.value);
    if (!parsed) {
      showError("Enter a canonical URL like https://github.com/owner/repository.");
      input.focus();
      return;
    }
    clearError();
    window.location.assign(`/${parsed.owner}/${parsed.repo}`);
  });

  if (input instanceof HTMLInputElement) {
    input.addEventListener("input", clearError);
  }
})();
