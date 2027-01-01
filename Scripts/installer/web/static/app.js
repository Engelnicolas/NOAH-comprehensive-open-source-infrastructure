// NOAH installer. Every page works without this file, except the live progress,
// the address lookup and the password button.
"use strict";
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

// Target: show only what concerns the choice, and submit nothing else.
const choices = $("[data-choices]");
if (choices) {
  const refresh = () => {
    const target = $("[name=target]:checked", choices)?.value;
    for (const part of $$("[data-for]", choices)) part.hidden = !part.dataset.for.split(" ").includes(target);
    const nodes = $("[name=garage_nodes]:checked", choices);
    if (nodes?.closest("[hidden]") && target === "aws") $("[name=garage_nodes][value='2']", choices).checked = true;
  };
  choices.addEventListener("change", refresh);
  refresh();
}

for (const button of $$("[data-preset]")) {
  button.addEventListener("click", () => {
    for (const box of $$("[data-applications] [type=checkbox]")) box.checked = button.dataset.preset === "full";
  });
}

const post = async (url) => {
  try {
    const reply = await fetch(url, { method: "POST" });
    return await reply.json();
  } catch {
    return { error: "The installer does not answer. Is it still running in the terminal?" };
  }
};

$("[data-my-address]")?.addEventListener("click", async (event) => {
  const result = $("[data-my-address-result]");
  event.target.disabled = true;
  const { ip, error } = await post("/api/my-address");
  event.target.disabled = false;
  result.textContent = error ?? `Cloudflare sees ${ip}.`;
  if (ip) {
    $("#operator_cidr").value = `${ip}/32`;
    $("#seen_ip").value = ip;
  }
});

for (const button of $$("[data-password]")) {
  const value = $(`[data-password-value="${button.dataset.password}"]`);
  button.addEventListener("click", async () => {
    if (value.textContent) {
      value.textContent = "";
      button.textContent = "Show the password";
      return;
    }
    const { password, error } = await post(`/api/password/${button.dataset.password}`);
    value.textContent = password ?? error;
    button.textContent = "Hide";
  });
}

// Live progress. The job does not depend on it: a page opened later catches up.
const job = $("[data-job]");
if (job) {
  const log = $("[data-log]");
  log.scrollTop = log.scrollHeight;
  const NOTES = { todo: "", running: "Running", done: "Done", skipped: "Already done", failed: "Failed",
    warning: "Did not work, not essential", waiting: "Waiting for your approval", stopped: "Stopped" };
  const duration = (seconds) => seconds < 60 ? `${Math.max(0, Math.round(seconds))} s` : `${Math.floor(seconds / 60)} min`;
  let offset = Number(job.dataset.offset);

  const draw = (data) => {
    for (const step of data.steps) {
      const line = $(`[data-step="${step.id}"]`);
      if (!line) continue;
      line.className = step.status;
      const spent = step.since && (step.status === "running" ? Date.now() / 1000 : step.until) - step.since;
      $("[data-note]", line).textContent = NOTES[step.status] + (spent >= 1 ? `, ${duration(spent)}` : "");
    }
    const waiting = data.waiting;
    $("[data-task]").textContent = waiting
      ? `${waiting.ready} of ${waiting.total} parts ready. ${waiting.pending.length ? `Waiting for ${waiting.pending.slice(0, 4).join(", ")}${waiting.pending.length > 4 ? "…" : ""}` : ""}`
      : data.task;
    if (data.log) {
      const atEnd = log.scrollHeight - log.scrollTop - log.clientHeight < 40;
      log.append(data.log);
      if (atEnd) log.scrollTop = log.scrollHeight;
    }
    offset = data.offset;
  };
  const poll = async () => {
    try {
      const reply = await fetch(`/api/jobs/${job.dataset.job}?offset=${offset}`);
      if (reply.status === 401) return location.reload();
      const data = await reply.json();
      draw(data);
      if (job.dataset.state === "running" && data.state !== "running") return location.reload();
    } catch {
      $("[data-message]").textContent = "The web server does not answer. The installation goes on: start `python3 noah.py web` again to follow it.";
    }
    if (job.dataset.state === "running") setTimeout(poll, 1500);
  };
  poll();
}
