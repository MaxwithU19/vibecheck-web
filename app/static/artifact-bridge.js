(() => {
  const readyType = "vibecheck:clipboard:ready";
  const requestType = "vibecheck:clipboard:request";
  const resultType = "vibecheck:clipboard:result";
  const requestIdPattern = /^[A-Za-z0-9_-]{1,64}$/;
  const maxClipboardBytes = 65536;
  const requestTimeoutMs = 2000;
  const fallbackReasons = new Set([
    "clipboard_unavailable",
    "permission_denied",
    "clipboard_failed",
    "timeout",
  ]);

  const fragment = new URLSearchParams(window.location.hash.replace(/^#/, ""));
  const token = fragment.get("vc-bridge");
  if (!token) {
    return;
  }

  try {
    window.history.replaceState(null, "", window.location.pathname + window.location.search);
  } catch {
    return;
  }

  const encoder = new TextEncoder();
  const pending = new Map();
  let fallback = null;

  const isPlainObject = (value) => {
    if (value === null || typeof value !== "object" || Array.isArray(value)) {
      return false;
    }
    const prototype = Object.getPrototypeOf(value);
    return prototype === Object.prototype || prototype === null;
  };

  const createRequestId = () => {
    const bytes = new Uint8Array(12);
    window.crypto.getRandomValues(bytes);
    return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
  };

  const showFallback = (text) => {
    if (!fallback) {
      const panel = document.createElement("section");
      panel.setAttribute("data-vibecheck-fallback", "");
      panel.setAttribute("aria-label", "Clipboard fallback");
      Object.assign(panel.style, {
        position: "fixed",
        right: "16px",
        bottom: "16px",
        zIndex: "2147483647",
        width: "min(440px, calc(100vw - 32px))",
        padding: "16px",
        border: "2px solid #0b6846",
        borderRadius: "12px",
        background: "#ffffff",
        color: "#12231a",
        boxShadow: "0 16px 40px rgba(0, 0, 0, 0.28)",
        fontFamily: "system-ui, sans-serif",
      });

      const heading = document.createElement("p");
      heading.textContent = "Clipboard unavailable. Copy the text below:";
      Object.assign(heading.style, {
        margin: "0 0 8px",
        color: "#12231a",
        fontWeight: "700",
      });

      const textarea = document.createElement("textarea");
      textarea.readOnly = true;
      textarea.setAttribute("aria-label", "Text to copy");
      Object.assign(textarea.style, {
        display: "block",
        width: "100%",
        minHeight: "96px",
        padding: "10px",
        border: "1px solid #455b50",
        borderRadius: "8px",
        background: "#ffffff",
        color: "#12231a",
        boxSizing: "border-box",
      });

      const close = document.createElement("button");
      close.type = "button";
      close.textContent = "Close";
      Object.assign(close.style, {
        marginTop: "10px",
        padding: "8px 12px",
        border: "1px solid #455b50",
        borderRadius: "8px",
        background: "#e9efea",
        color: "#12231a",
        cursor: "pointer",
      });
      close.addEventListener("click", () => {
        panel.remove();
        fallback = null;
      });

      panel.append(heading, textarea, close);
      document.body.append(panel);
      fallback = { panel, textarea };
    }

    fallback.panel.hidden = false;
    fallback.textarea.value = text;
    fallback.textarea.focus();
    fallback.textarea.select();
  };

  const resolveResult = (message) => {
    if (message.type !== resultType || message.v !== 1) {
      return;
    }
    if (message.token !== token || typeof message.request_id !== "string") {
      return;
    }
    if (!requestIdPattern.test(message.request_id)) {
      return;
    }
    const request = pending.get(message.request_id);
    if (!request) {
      return;
    }
    pending.delete(message.request_id);
    window.clearTimeout(request.timer);
    const ok = message.ok === true;
    const reason = typeof message.reason === "string" ? message.reason : null;
    if (!ok && reason && fallbackReasons.has(reason)) {
      showFallback(request.text);
    }
    request.resolve({ ok, reason });
  };

  window.addEventListener("message", (event) => {
    if (event.source !== window.parent) {
      return;
    }
    if (!isPlainObject(event.data)) {
      return;
    }
    resolveResult(event.data);
  });

  const copy = (text, requestId) => {
    if (typeof text !== "string") {
      return Promise.resolve({ ok: false, reason: "invalid_text" });
    }
    if (encoder.encode(text).byteLength > maxClipboardBytes) {
      return Promise.resolve({ ok: false, reason: "too_large" });
    }
    const id =
      typeof requestId === "string" && requestIdPattern.test(requestId)
        ? requestId
        : createRequestId();

    return new Promise((resolve) => {
      const timer = window.setTimeout(() => {
        pending.delete(id);
        resolve({ ok: false, reason: "timeout" });
      }, requestTimeoutMs);
      pending.set(id, { resolve, timer, text });
      window.parent.postMessage(
        {
          type: requestType,
          v: 1,
          token,
          request_id: id,
          text,
        },
        "*",
      );
    });
  };

  Object.defineProperty(window, "vibecheckCopy", {
    value: copy,
    configurable: false,
    enumerable: false,
    writable: false,
  });

  window.parent.postMessage({ type: readyType, v: 1, token }, "*");
})();
