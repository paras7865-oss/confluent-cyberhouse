// Cyberhouse dashboard: draws the snapshots the server pushes over /ws. No framework, no build step.
(function () {
  "use strict";

  const VERDICT = { WATCH: "Watch", ESCALATE_SOC: "Escalate to the SOC", RECOMMEND_CONTAIN: "Containment recommended" };
  const VERDICT_INLINE = { IGNORE: "ignored", WATCH: "watch", ESCALATE_SOC: "escalated to the SOC", RECOMMEND_CONTAIN: "containment recommended" };
  const FEED = { lightning: "Served by Lightning Tables", kafka: "Live from Kafka", mock: "Demo feed" };
  const $ = (id) => document.getElementById(id);
  const drawn = {};           // last drawn signature per section, so unchanged sections are left alone
  const openDetails = new Set();  // incidents whose reasoning is expanded, kept across redraws
  const seenSteps = new Map();    // step key -> time it first appeared, to outline what is new
  const adding = new Map();       // address -> "busy" or an error message
  let firstDraw = true;

  function esc(value) {
    return String(value == null ? "" : value).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }
  function changed(section, data) {
    const signature = JSON.stringify(data);
    if (drawn[section] === signature) return false;
    drawn[section] = signature;
    return true;
  }
  const count = (n) => Number(n || 0).toLocaleString("en-US");
  const sentence = (parts) => { const text = parts.join(", "); return text.charAt(0).toUpperCase() + text.slice(1); };

  function drawTop(snap) {
    $("clock").textContent = snap.office_clock || "--:--";
    $("n-logs").textContent = count(snap.funnel.logs);
    $("n-signals").textContent = count(snap.funnel.signals);
    $("n-human").textContent = count(snap.funnel.need_human);
    $("n-ignored").textContent = count(snap.tally.IGNORE);

    const error = snap.connection_error;
    $("link").dataset.state = snap.live ? "live" : error ? "down" : "waiting";
    $("link-text").textContent = snap.live ? FEED[snap.source] || "Live" : error ? "Feed down" : "Waiting for data";
    $("alert").hidden = !error;
    if (error) $("alert").textContent = error.detail;

    const missing = snap.missing_tables || [];
    $("missing").hidden = !missing.length;
    if (missing.length) {
      $("missing").textContent = `Enable a Lightning Table on ${missing.join(", ")} (Console, Topics, + Enable). Until then that part of the page stays empty.`;
    }
  }

  function outcome(incident) {
    const minutes = incident.minutes_to_worst;
    const after = minutes > 0 ? `, ${minutes} minutes after the first signal` : "";
    const steps = incident.steps.length;
    if (incident.worst_decision === "RECOMMEND_CONTAIN") {
      return `Containment recommended at ${incident.worst_clock}${after}` + (steps > 1 ? ` (step ${incident.worst_step} of ${steps}).` : ".");
    }
    if (incident.worst_decision === "ESCALATE_SOC") return `Escalated to the SOC at ${incident.worst_clock}${after}.`;
    return `Under watch since ${incident.first_clock}. Nothing explains it, and nothing has followed yet.`;
  }

  function stepHtml(incident, step, now) {
    const key = `${incident.entity_id}|${step.from}|${step.signals}|${step.decision}`;
    if (!seenSteps.has(key)) seenSteps.set(key, firstDraw ? 0 : now);
    const fresh = now - seenSteps.get(key) < 5000 ? " fresh" : "";
    const when = step.count > 1 ? `${step.from} to ${step.to}, ${step.count} times` : step.from;
    const stage = step.attack_stage && step.attack_stage !== "None" ? step.attack_stage : "";
    return `<li class="${fresh.trim()}" data-decision="${esc(step.decision)}">
      <div class="when">${esc(when)}</div>
      <div class="what">${esc(sentence(step.evidence))}</div>
      <div class="stage-name">${esc(stage)}</div>
    </li>`;
  }

  function intelHtml(incident) {
    const address = incident.destination;
    if (!address) return "";
    if (incident.destination_intel) {
      return `<div class="intel-row"><span class="intel-chip">${esc(address)} is in threat intel: ${esc(incident.destination_intel.category)}</span></div>`;
    }
    const state = adding.get(address);
    const busy = state === "busy";
    return `<div class="intel-row">
      <button class="add-intel" data-address="${esc(address)}"${busy ? " disabled" : ""}>${busy ? "Adding" : `Add ${esc(address)} to threat intel`}</button>
      <span class="hint">The agent checks this table before its next decision.</span>
      ${state && !busy ? `<span class="form-error">${esc(state)}</span>` : ""}
    </div>`;
  }

  function incidentHtml(incident, now) {
    const profile = incident.profile || {};
    const kind = profile.entity_type === "host" ? `host ${incident.entity_id}` : (profile.entity_type || "").replace("_", " ");
    const meta = [kind, profile.department, profile.criticality ? `${profile.criticality} criticality` : ""].filter(Boolean).join(", ");
    const open = openDetails.has(incident.entity_id) ? " open" : "";
    return `<article class="incident" data-decision="${esc(incident.worst_decision)}">
      <div class="incident-head">
        <div><div class="who">${esc(profile.display_name || incident.entity_id)}</div><div class="meta">${esc(meta)}</div></div>
        <div class="verdict" data-decision="${esc(incident.worst_decision)}">${esc(VERDICT[incident.worst_decision] || incident.worst_decision)}</div>
      </div>
      <ol class="chain">${incident.steps.map((step) => stepHtml(incident, step, now)).join("")}</ol>
      <div class="incident-body">
        <p class="outcome">${esc(outcome(incident))}</p>
        ${incident.recommended_action ? `<p class="next"><b>Next step.</b> ${esc(incident.recommended_action)}</p>` : ""}
        ${incident.context_used ? `<p class="looked"><b>The agent looked up, in Lightning Tables:</b> ${esc(incident.context_used)}</p>` : ""}
        ${intelHtml(incident)}
        <details data-entity="${esc(incident.entity_id)}"${open}>
          <summary>Why the agent decided this</summary>
          <ol>${incident.steps.map((step) => `<li><b>${esc(step.from)}, ${esc(VERDICT_INLINE[step.decision] || step.decision)}.</b> ${esc(step.reason || "")}</li>`).join("")}</ol>
          ${profile.expected_behaviour ? `<p class="expected"><b>What the profile expects:</b> ${esc(profile.expected_behaviour)}</p>` : ""}
        </details>
      </div>
    </article>`;
  }

  function drawIncidents(snap) {
    const now = Date.now();
    const recent = [...seenSteps.values()].some((at) => now - at < 5600);
    if (!changed("incidents", [snap.incidents, [...adding]]) && !recent) return;
    const list = $("incident-list");
    if (!snap.incidents.length) {
      const waiting = !snap.funnel.signals && !snap.tally.IGNORE;
      const text = waiting
        ? (snap.source === "lightning"
            ? "Waiting for data. Run uv run pipeline, enable the Lightning Tables, then uv run log-sim."
            : "Waiting for data. Run uv run pipeline, then uv run log-sim.")
        : `Nothing needs a person. ${count(snap.funnel.signals)} windows flagged so far, all explained or still with the agent.`;
      list.innerHTML = `<div class="empty"><strong>No incidents</strong><span>${esc(snap.mock && waiting ? "The demo morning is starting. The first hour at the office is quiet." : text)}</span></div>`;
    } else {
      list.innerHTML = snap.incidents.map((incident) => incidentHtml(incident, now)).join("");
    }
    firstDraw = false;
  }

  function drawAside(snap) {
    $("pending-section").hidden = !snap.pending.length;
    if (changed("pending", snap.pending)) {
      $("pending-list").innerHTML = snap.pending.map((item) => `
        <li><div class="line1"><span class="who">${esc(item.display_name)}</span><span class="when">${esc(item.office_clock)}</span></div>
        <div class="why">${esc(sentence(item.evidence))}</div></li>`).join("");
    }
    if (changed("ignored", snap.ignored)) {
      $("ignored-hint").hidden = snap.ignored.length > 0;
      $("ignored-list").innerHTML = snap.ignored.map((item) => `
        <li><div class="line1"><span class="who">${esc(item.display_name)}</span><span class="when">${esc(item.count > 1 ? `${item.first_clock} to ${item.office_clock}, ${item.count} times` : item.office_clock)}</span></div>
        <div>${esc(sentence(item.evidence))}</div>
        <div class="why">${esc(item.reason || "")}</div></li>`).join("");
    }
    if (changed("intel", snap.intel)) {
      $("intel-list").innerHTML = snap.intel.map((row) => `
        <li class="${String(row.added_by || "").startsWith("analyst") ? "new" : ""}">
          <div class="line1"><span class="who">${esc(row.indicator)}</span><span class="when">${esc(row.added_by || "")}</span></div>
          <div>${esc(row.category || "")}</div>
          ${row.note ? `<div class="why">${esc(row.note)}</div>` : ""}</li>`).join("")
        || `<li><div class="why">No rows yet.</div></li>`;
    }
  }

  function draw(snap) {
    drawTop(snap);
    drawIncidents(snap);
    drawAside(snap);
  }

  // Expanded reasoning stays expanded when the card is redrawn.
  document.addEventListener("toggle", (event) => {
    const entity = event.target.dataset && event.target.dataset.entity;
    if (!entity) return;
    if (event.target.open) openDetails.add(entity); else openDetails.delete(entity);
  }, true);

  document.addEventListener("click", async (event) => {
    const button = event.target.closest(".add-intel");
    if (!button) return;
    const address = button.dataset.address;
    adding.set(address, "busy");
    try {
      const response = await fetch("/api/threat-intel", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ indicator: address, category: "exfiltration drop site", note: "Added by an analyst from the incident" }),
      });
      if (response.ok) adding.delete(address);
      else adding.set(address, (await response.json()).error || "Could not add it.");
    } catch (error) {
      adding.set(address, "Could not reach the dashboard server.");
    }
  });

  function connect() {
    const socket = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws`);
    socket.onmessage = (message) => draw(JSON.parse(message.data));
    socket.onclose = () => {
      $("link").dataset.state = "down";
      $("link-text").textContent = "Dashboard stopped";
      setTimeout(connect, 2000);
    };
  }

  connect();
})();
