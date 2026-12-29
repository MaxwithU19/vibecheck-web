(() => {
  const root = document.querySelector("[data-viewer]");
  if (!(root instanceof HTMLElement)) {
    return;
  }

  const artifactOrigin = root.dataset.artifactOrigin || "";
  const expectedOrigin = artifactOrigin || "null";
  const readyType = "vibecheck:clipboard:ready";
  const requestType = "vibecheck:clipboard:request";
  const resultType = "vibecheck:clipboard:result";
  const requestIdPattern = /^[A-Za-z0-9_-]{1,64}$/;
  const maxClipboardBytes = 65536;
  const maxRequestsPerWindow = 10;
  const rateWindowMs = 10000;
  const clipboardTimeoutMs = 2000;

  const statusElement = root.querySelector("[data-copy-status]");
  const fallbackPanel = root.querySelector("[data-copy-fallback]");
  const fallbackText = root.querySelector("#copy-fallback-text");
  const fallbackClose = root.querySelector("[data-copy-fallback-close]");

  const setStatus = (message) => {
    if (statusElement instanceof HTMLElement) {
      statusElement.textContent = message;
    }
  };

  const showFallback = (text) => {
    if (!(fallbackPanel instanceof HTMLElement) || !(fallbackText instanceof HTMLTextAreaElement)) {
      setStatus("Clipboard unavailable.");
      return;
    }
    fallbackText.value = text;
    fallbackPanel.hidden = false;
    fallbackText.focus();
    fallbackText.select();
    setStatus("Clipboard unavailable. Copy from the text box.");
  };

  const hideFallback = () => {
    if (fallbackPanel instanceof HTMLElement) {
      fallbackPanel.hidden = true;
    }
  };

  if (fallbackClose instanceof HTMLButtonElement) {
    fallbackClose.addEventListener("click", hideFallback);
  }
  root.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      hideFallback();
    }
  });

  const writeClipboard = async (text) => {
    if (
      !navigator.clipboard ||
      typeof navigator.clipboard.writeText !== "function"
    ) {
      return { ok: false, reason: "clipboard_unavailable" };
    }
    let timer;
    try {
      const write = navigator.clipboard.writeText(text);
      const timeout = new Promise((_, reject) => {
        timer = window.setTimeout(() => {
          const error = new Error("Clipboard timeout");
          error.name = "TimeoutError";
          reject(error);
        }, clipboardTimeoutMs);
      });
      await Promise.race([write, timeout]);
      return { ok: true, reason: null };
    } catch (error) {
      if (error instanceof Error && error.name === "TimeoutError") {
        return { ok: false, reason: "timeout" };
      }
      if (error instanceof Error && error.name === "NotAllowedError") {
        return { ok: false, reason: "permission_denied" };
      }
      return { ok: false, reason: "clipboard_failed" };
    } finally {
      window.clearTimeout(timer);
    }
  };

  const copyOrFallback = async (text, successMessage) => {
    const result = await writeClipboard(text);
    if (result.ok) {
      setStatus(successMessage);
      return;
    }
    showFallback(text);
  };

  const fetchPrompt = async (resource) => {
    try {
      const response = await fetch(resource, {
        credentials: "same-origin",
        cache: "no-store",
      });
      if (!response.ok) {
        throw new Error("Prompt request failed");
      }
      return await response.text();
    } catch {
      setStatus("Could not load the prompt bundle.");
      return null;
    }
  };

  root.addEventListener("click", async (event) => {
    const target = event.target;
    if (!(target instanceof Element)) {
      return;
    }
    const button = target.closest("[data-copy-action]");
    if (!(button instanceof HTMLButtonElement)) {
      return;
    }
    const action = button.dataset.copyAction;
    if (action === "share") {
      await copyOrFallback(button.dataset.copyValue || "", "Share link copied.");
    } else if (action === "badge") {
      await copyOrFallback(button.dataset.copyValue || "", "Badge markdown copied.");
    } else if (action === "prompt") {
      const resource = button.dataset.copyResource;
      if (!resource) {
        return;
      }
      const text = await fetchPrompt(resource);
      if (text !== null) {
        await copyOrFallback(text, "Prompt bundle copied.");
      }
    }
  });

  const tabs = [...root.querySelectorAll('[role="tab"]')];
  const panels = [...root.querySelectorAll('[role="tabpanel"]')];

  const activateTab = (tab, moveFocus) => {
    const key = tab.dataset.tab;
    tabs.forEach((candidate) => {
      const selected = candidate === tab;
      candidate.setAttribute("aria-selected", String(selected));
      candidate.tabIndex = selected ? 0 : -1;
    });
    panels.forEach((panel) => {
      panel.hidden = panel.dataset.panel !== key;
    });
    if (moveFocus) {
      tab.focus();
    }
  };

  tabs.forEach((tab, index) => {
    tab.addEventListener("click", () => activateTab(tab, false));
    tab.addEventListener("keydown", (event) => {
      let nextIndex = null;
      if (event.key === "ArrowRight") {
        nextIndex = (index + 1) % tabs.length;
      } else if (event.key === "ArrowLeft") {
        nextIndex = (index - 1 + tabs.length) % tabs.length;
      } else if (event.key === "Home") {
        nextIndex = 0;
      } else if (event.key === "End") {
        nextIndex = tabs.length - 1;
      }
      if (nextIndex !== null) {
        event.preventDefault();
        activateTab(tabs[nextIndex], true);
      }
    });
  });

  const isPlainObject = (value) => {
    if (value === null || typeof value !== "object" || Array.isArray(value)) {
      return false;
    }
    const prototype = Object.getPrototypeOf(value);
    return prototype === Object.prototype || prototype === null;
  };

  const constantTimeEqual = (left, right) => {
    if (typeof left !== "string" || typeof right !== "string") {
      return false;
    }
    const encoder = new TextEncoder();
    const leftBytes = encoder.encode(left);
    const rightBytes = encoder.encode(right);
    const length = Math.max(leftBytes.length, rightBytes.length);
    let difference = leftBytes.length ^ rightBytes.length;
    for (let index = 0; index < length; index += 1) {
      difference |= (leftBytes[index] || 0) ^ (rightBytes[index] || 0);
    }
    return difference === 0;
  };

  const createNonce = () => {
    const bytes = new Uint8Array(16);
    window.crypto.getRandomValues(bytes);
    return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
  };

  const frameStates = new Map();
  const iframeElements = [...root.querySelectorAll("iframe[data-artifact-src]")];

  const findState = (source) => {
    for (const state of frameStates.values()) {
      if (state.iframe.contentWindow === source) {
        return state;
      }
    }
    return null;
  };

  const postResult = (state, requestId, ok, reason) => {
    if (!state.iframe.contentWindow) {
      return;
    }
    state.iframe.contentWindow.postMessage(
      {
        type: resultType,
        v: 1,
        token: state.token,
        request_id: requestId,
        ok,
        reason,
      },
      artifactOrigin || "*",
    );
  };

  const handleClipboardRequest = async (state, message) => {
    if (message.v !== 1) {
      return;
    }
    if (!constantTimeEqual(message.token, state.token)) {
      return;
    }
    if (
      typeof message.request_id !== "string" ||
      !requestIdPattern.test(message.request_id)
    ) {
      return;
    }
    if (typeof message.text !== "string") {
      return;
    }
    if (new TextEncoder().encode(message.text).byteLength > maxClipboardBytes) {
      return;
    }
    if (!state.ready) {
      return;
    }
    const now = performance.now();
    state.requestTimes = state.requestTimes.filter((time) => now - time < rateWindowMs);
    if (state.requestTimes.length >= maxRequestsPerWindow) {
      postResult(state, message.request_id, false, "rate_limited");
      return;
    }
    state.requestTimes.push(now);

    const result = await writeClipboard(message.text);
    postResult(state, message.request_id, result.ok, result.reason);
  };

  window.addEventListener("message", (event) => {
    const state = findState(event.source);
    if (!state || event.origin !== expectedOrigin) {
      return;
    }
    const message = event.data;
    if (!isPlainObject(message)) {
      return;
    }
    if (message.type === readyType) {
      if (message.v === 1 && constantTimeEqual(message.token, state.token)) {
        state.ready = true;
      }
      return;
    }
    if (message.type !== requestType) {
      return;
    }
    void handleClipboardRequest(state, message);
  });

  iframeElements.forEach((iframe) => {
    if (!(iframe instanceof HTMLIFrameElement)) {
      return;
    }
    const baseSource = iframe.dataset.artifactSrc;
    if (!baseSource) {
      return;
    }
    const token = createNonce();
    frameStates.set(iframe, {
      iframe,
      token,
      ready: false,
      requestTimes: [],
    });
    iframe.src = `${baseSource}#vc-bridge=${token}`;
  });
})();
