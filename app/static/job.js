(() => {
  const root = document.querySelector("[data-job-progress]");
  if (!(root instanceof HTMLElement)) {
    return;
  }

  const eventsUrl = root.dataset.eventsUrl;
  const viewerUrl = root.dataset.viewerUrl;
  const statusMessage = root.querySelector("[data-status-message]");
  const statusBadge = root.querySelector("[data-job-state]");
  const connectionStatus = root.querySelector("[data-connection-status]");
  const progressBar = root.querySelector("[data-progress-bar]");
  const stages = [...root.querySelectorAll("[data-stage]")];
  const order = stages.map((stage) => stage.dataset.stage);
  const progressByStage = {
    preflight: 8,
    cloning: 24,
    scanning: 46,
    mapping: 65,
    briefing: 80,
    saving: 94,
  };

  if (!eventsUrl || root.dataset.jobStatus === "failed") {
    return;
  }

  const setText = (element, value) => {
    if (element instanceof HTMLElement) {
      element.textContent = value;
    }
  };

  const advance = (stage) => {
    const activeIndex = order.indexOf(stage);
    stages.forEach((item, index) => {
      item.classList.toggle("is-complete", activeIndex < 0 || index < activeIndex);
      item.classList.toggle("is-active", index === activeIndex);
      if (index === activeIndex) {
        item.setAttribute("aria-current", "step");
      } else {
        item.removeAttribute("aria-current");
      }
    });
    if (progressBar instanceof HTMLElement) {
      progressBar.style.width = `${progressByStage[stage] ?? 100}%`;
    }
  };

  const complete = (data) => {
    stages.forEach((item) => {
      item.classList.remove("is-active");
      item.classList.add("is-complete");
      item.removeAttribute("aria-current");
    });
    if (progressBar instanceof HTMLElement) {
      progressBar.style.width = "100%";
    }
    root.dataset.jobStatus = "complete";
    setText(statusMessage, "Scan complete. Opening the shareable result…");
    setText(connectionStatus, "Complete");
    const target = typeof data.result_url === "string" ? data.result_url : viewerUrl;
    if (target) {
      window.location.assign(target);
    }
  };

  const fail = (data) => {
    root.dataset.jobStatus = "failed";
    setText(statusBadge, "failed");
    const message =
      typeof data.message === "string" && data.message
        ? data.message
        : "The scan could not be completed.";
    setText(statusMessage, message);
    setText(connectionStatus, "Scan stopped");
    stages.forEach((item) => {
      item.classList.remove("is-active");
    });
  };

  const source = new EventSource(eventsUrl);

  source.addEventListener("open", () => {
    setText(connectionStatus, "Live updates connected");
  });

  for (const stage of ["preflight", "cloning", "scanning", "mapping", "briefing", "saving"]) {
    source.addEventListener(stage, (event) => {
      advance(stage);
      setText(connectionStatus, `Stage: ${stage}`);
    });
  }

  source.addEventListener("complete", (event) => {
    source.close();
    const payload = JSON.parse(event.data);
    complete(payload.data || {});
  });

  source.addEventListener("failed", (event) => {
    source.close();
    const payload = JSON.parse(event.data);
    fail(payload.data || {});
  });

  source.addEventListener("error", () => {
    if (root.dataset.jobStatus !== "complete" && root.dataset.jobStatus !== "failed") {
      setText(connectionStatus, "Connection interrupted. Reconnecting…");
    }
  });
})();
