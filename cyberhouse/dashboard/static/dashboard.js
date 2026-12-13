// Confluent Cyberhouse dashboard: draws the snapshots the server pushes over /ws. No framework, no build step.
(function () {
  "use strict";

  const STATUS_WORD = { quiet: "Quiet", explained: "Explained", flagged: "With the agent", watch: "Watch", escalate: "Escalate to the SOC", contain: "Containment recommended" };
  const DECISION_STATUS = { IGNORE: "explained", WATCH: "watch", ESCALATE_SOC: "escalate", RECOMMEND_CONTAIN: "contain" };
  const DECISION_INLINE = { IGNORE: "ignored", WATCH: "watch", ESCALATE_SOC: "escalated to the SOC", RECOMMEND_CONTAIN: "containment recommended" };
  const CHIP_ORDER = ["all", "contain", "escalate", "watch", "flagged", "explained", "quiet"];
  const CHIP_WORD = { all: "All", contain: "Contain", escalate: "Escalate", watch: "Watch", flagged: "With the agent", explained: "Explained", quiet: "Quiet" };
  const HOT = new Set(["watch", "escalate", "contain"]);
  const FEED = { lightning: "Served by Lightning Tables", kafka: "Live from Kafka", mock: "Demo feed" };
  const ACTIVITY_EVERY_MS = 2000;

  const $ = (id) => document.getElementById(id);
  const drawn = {};            // last drawn signature per section, so unchanged sections are left alone
  const lastStatus = new Map(); // entity -> status, to pulse a tile when it turns hot
  const freshTiles = new Map(); // entity -> time it turned hot
  const seenSteps = new Map();  // step key -> time it first appeared
  const adding = new Map();     // address -> "busy" or an error message
  let snapshot = null;
  let filter = "all";
  let selected = null;          // entity id shown in the detail panel
  let pinned = false;           // true once the person picked an entity; false means follow the most urgent
  let activity = null;          // {entity_id, rows, millis, served_by} or {entity_id, error}
  let activityTimer = 0;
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
  const sentence = (parts) => { const text = (parts || []).join(", "); return text.charAt(0).toUpperCase() + text.slice(1); };
  const metaOf = (entity) => [entity.entity_type === "host" ? `host ${entity.entity_id}` : String(entity.entity_type || "").replace("_", " "),
                              entity.department, entity.criticality ? `${entity.criticality} criticality` : ""].filter(Boolean).join(", ");

  // What is known about one entity, gathered from the snapshot.
  function about(entityId) {
    const snap = snapshot;
    return {
      entity: snap.entities.find((e) => e.entity_id === entityId),
      incident: snap.incidents.find((i) => i.entity_id === entityId),
      ignored: snap.ignored.find((i) => i.entity_id === entityId),
      pending: snap.pending.filter((p) => p.entity_id === entityId),
    };
  }
  function latestLine(entityId) {
    const known = about(entityId);
    if (known.incident) { const step = known.incident.steps[known.incident.steps.length - 1]; return `${step.to}: ${sentence(step.evidence)}`; }
    if (known.pending.length) return `${known.pending[0].office_clock}: ${sentence(known.pending[0].evidence)}, with the agent`;
    if (known.ignored) return `${known.ignored.office_clock}: ${sentence(known.ignored.evidence)}, explained`;
    return "Nothing flagged";
  }

  // ---- top ------------------------------------------------------------------

  function drawTop(snap) {
    $("clock").textContent = snap.office_clock || "--:--";
    $("n-logs").textContent = count(snap.funnel.logs);
    $("n-signals").textContent = count(snap.funnel.signals);
    $("n-human").textContent = count(snap.funnel.need_human);
    $("n-ignored").textContent = count(snap.tally.IGNORE);
    $("n-entities").textContent = count(snap.funnel.entities);

    const error = snap.connection_error;
    $("link").dataset.state = snap.live ? "live" : error ? "down" : "waiting";
    $("link-text").textContent = snap.live ? FEED[snap.source] || "Live" : error ? "Feed down" : "Waiting for data";
    $("alert").hidden = !error;
    if (error) $("alert").textContent = error.detail;
    const missing = snap.missing_tables || [];
    $("missing").hidden = !missing.length;
    if (missing.length) $("missing").textContent = `Enable a Lightning Table on ${missing.join(", ")} (Console, Topics, + Enable). Until then that part of the page stays empty.`;
  }

  // ---- the estate grid ---------------------------------------------------------

  function drawGrid(snap) {
    const now = Date.now();
    for (const entity of snap.entities) {
      const before = lastStatus.get(entity.entity_id);
      if (before !== entity.status) {
        if (!firstDraw && HOT.has(entity.status)) freshTiles.set(entity.entity_id, now);
        lastStatus.set(entity.entity_id, entity.status);
      }
    }
    const pulsing = [...freshTiles].filter(([, at]) => now - at < 3400).map(([id]) => id);
    if (!changed("grid", [snap.entities.map((e) => [e.entity_id, e.status]), filter, selected, pulsing])) return;

    const totals = { all: snap.entities.length };
    for (const entity of snap.entities) totals[entity.status] = (totals[entity.status] || 0) + 1;
    $("chips").innerHTML = CHIP_ORDER.filter((status) => status === "all" || totals[status] || status === filter).map((status) =>
      `<button class="chip" data-status="${status}" aria-pressed="${filter === status}"><i aria-hidden="true"></i>${CHIP_WORD[status]} <b>${totals[status] || 0}</b></button>`).join("");

    if (!snap.entities.length) return;
    const departments = new Map();
    for (const entity of snap.entities) {
      if (!departments.has(entity.department)) departments.set(entity.department, []);
      departments.get(entity.department).push(entity);
    }
    $("grid").innerHTML = [...departments].map(([department, entities]) => `
      <div class="dept"><div class="dept-name">${esc(department)}</div><div class="tiles">${entities.map((entity) => {
        const classes = ["tile", filter !== "all" && entity.status !== filter ? "dim" : "", entity.entity_id === selected ? "selected" : "",
                         pulsing.includes(entity.entity_id) ? "fresh" : ""].filter(Boolean).join(" ");
        return `<button class="${classes}" data-entity="${esc(entity.entity_id)}" data-kind="${entity.entity_type === "host" ? "host" : "user"}" data-status="${esc(entity.status)}" aria-label="${esc(entity.display_name)}, ${esc(STATUS_WORD[entity.status] || entity.status)}"></button>`;
      }).join("")}</div></div>`).join("");
  }

  // ---- lists ---------------------------------------------------------------------

  function drawLists(snap) {
    if (changed("urgent", [snap.incidents, selected])) {
      $("urgent-list").innerHTML = snap.incidents.map((incident) => {
        const status = DECISION_STATUS[incident.worst_decision];
        const profile = incident.profile || {};
        const last = incident.steps[incident.steps.length - 1];
        return `<li data-status="${status}" class="${incident.entity_id === selected ? "selected" : ""}"><button class="row" data-entity="${esc(incident.entity_id)}">
          <div class="line1"><span class="who">${esc(profile.display_name || incident.entity_id)}</span><span class="when">since ${esc(incident.first_clock)}</span></div>
          <div><span class="verdict-word">${esc(STATUS_WORD[status])}.</span> ${esc(sentence(last.evidence))}</div></button></li>`;
      }).join("") || `<li class="none">Nothing needs a person.</li>`;
    }
    if (changed("ignored", [snap.ignored, selected])) {
      $("ignored-list").innerHTML = snap.ignored.map((item) => `
        <li class="${item.entity_id === selected ? "selected" : ""}"><button class="row" data-entity="${esc(item.entity_id)}">
          <div class="line1"><span class="who">${esc(item.display_name)}</span><span class="when">${esc(item.count > 1 ? `${item.count} times` : item.office_clock)}</span></div>
          <div>${esc(sentence(item.evidence))}</div></button></li>`).join("")
        || `<li class="none">Signals the agent matched to approved travel, scheduled jobs and authorised activity appear here.</li>`;
    }
    if (changed("intel", snap.intel)) {
      $("intel-list").innerHTML = snap.intel.map((row) => `
        <li class="${String(row.added_by || "").startsWith("analyst") ? "new" : ""}">
          <div class="line1"><span class="who">${esc(row.indicator)}</span><span class="when">${esc(row.added_by || "")}</span></div>
          <div>${esc(row.category || "")}</div></li>`).join("") || `<li class="none">No rows yet.</li>`;
    }
  }

  // ---- the detail panel ------------------------------------------------------------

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

  const stepKey = (incident, step) => `${incident.entity_id}|${step.from}|${step.signals}|${step.decision}`;
  // Every step of every incident is noted when it first arrives, whether or not its panel is open,
  // so opening a panel later does not mark old steps as new.
  function noteSteps(snap) {
    const now = Date.now();
    for (const incident of snap.incidents) {
      for (const step of incident.steps) {
        const key = stepKey(incident, step);
        if (!seenSteps.has(key)) seenSteps.set(key, firstDraw ? 0 : now);
      }
    }
  }

  function chainHtml(incident, now) {
    return `<ol class="chain">${incident.steps.map((step) => {
      const fresh = now - (seenSteps.get(stepKey(incident, step)) || 0) < 6000 ? "fresh" : "";
      const when = step.count > 1 ? `${step.from} to ${step.to}, ${step.count} times` : step.from;
      const stage = step.attack_stage && step.attack_stage !== "None" ? `, ${step.attack_stage.toLowerCase()}` : "";
      return `<li class="${fresh}" data-decision="${esc(step.decision)}">
        <div class="what">${esc(sentence(step.evidence))}</div>
        <div class="meta-line">${esc(when)}${esc(stage)}: ${esc(DECISION_INLINE[step.decision] || step.decision)}</div>
        <div class="reason">${esc(step.reason || "")}</div></li>`;
    }).join("")}</ol>`;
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
      ${state && !busy ? `<span class="form-error">${esc(state)}</span>` : ""}</div>`;
  }

  function megabytes(value) {
    return value >= 1000 ? `${(value / 1000).toFixed(1)} GB` : `${Math.round(value)} MB`;
  }

  function activityHtml(entity) {
    const isHost = entity.entity_type === "host";
    const title = isHost ? "Data sent out of the network, per five minutes" : "Data downloaded, per five minutes";
    if (!activity || activity.entity_id !== entity.entity_id) return `<h4>${title}</h4><p class="served">Looking it up.</p>`;
    if (activity.error) return `<h4>${title}</h4><p class="form-error">${esc(activity.error)}</p>`;
    const rows = activity.rows;
    const served = activity.served_by === "lightning"
      ? `<b>Lightning Table lookup</b> on entity_features by entity_id: ${rows.length} rows in ${activity.millis} ms`
      : `From the ${activity.served_by === "mock" ? "demo" : "Kafka"} feed. With the live feed this is a Lightning Table lookup by entity_id.`;
    if (!rows.length) return `<h4>${title}</h4><p class="served">No activity recorded yet.</p><p class="served">${served}</p>`;

    const value = (row) => Number((isHost ? row.mb_out_external : row.download_mb) || 0);
    const expected = (row) => (isHost && row.expected_max_mb_out != null ? Number(row.expected_max_mb_out) : null);
    const peak = Math.max(...rows.map(value));
    if (peak <= 0) return `<h4>${title}</h4><p class="served">${isHost ? "Nothing sent out yet." : "No downloads this morning."}</p><p class="served">${served}</p>`;
    // Bars sit where their window is in time, so a quiet hour shows as a gap, not as nothing.
    const minuteOf = (row) => { const [h, m] = String(row.office_clock).split(":").map(Number); return h * 60 + m; };
    const firstMinute = minuteOf(rows[0]);
    const slot = (row) => Math.round((minuteOf(row) - firstMinute) / 5);
    const slots = Math.max(slot(rows[rows.length - 1]) + 1, 24);
    // Scale to the data; the expected line only sets the scale when it is near the data, so a calm entity is not flattened.
    const calmExpected = Math.max(0, ...rows.map(expected).filter((v) => v != null && v <= Math.max(peak, 50) * 4));
    const top = Math.max(peak, calmExpected, 10) * 1.12;
    const W = 420, H = 118, left = 4, right = 4, base = 98, height = 82;
    const step = (W - left - right) / slots;
    const y = (v) => base - Math.min(v / top, 1) * height;
    const bars = rows.map((row) => {
      const v = value(row), e = expected(row), i = slot(row);
      const over = e != null && v > e && v >= 500;
      return `<rect class="bar${over ? " over" : ""}" x="${(left + i * step + 0.6).toFixed(1)}" y="${y(v).toFixed(1)}" width="${Math.max(step - 1.2, 1).toFixed(1)}" height="${(base - y(v)).toFixed(1)}"><title>${esc(row.office_clock)}: ${megabytes(v)}</title></rect>`;
    }).join("");
    const points = rows.map((row) => (expected(row) == null ? null : `${(left + slot(row) * step + step / 2).toFixed(1)},${y(expected(row)).toFixed(1)}`)).filter(Boolean);
    const line = points.length > 1 ? `<polyline class="expected-line" points="${points.join(" ")}"/>` : "";
    return `<h4>${title}</h4>
      <div class="activity">
        <svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${title}. Peak ${megabytes(peak)}.">
          ${bars}${line}
          <text x="${left}" y="11">peak ${megabytes(peak)}</text>
          <text x="${left}" y="${H - 4}">${esc(rows[0].office_clock)}</text>
          <text x="${W - right}" y="${H - 4}" text-anchor="end">${esc(rows[rows.length - 1].office_clock)}</text>
        </svg>
        <div class="key"><span><span class="box"></span>per window</span>
          ${isHost ? `<span><span class="box over"></span>above what was expected</span><span><i></i>the most the anomaly detector expected</span>` : ""}</div>
      </div>
      <p class="served">${served}</p>`;
  }

  function drawDetail(snap) {
    if (!pinned) selected = snap.incidents.length ? snap.incidents[0].entity_id : selected;
    const panel = $("detail");
    if (!selected || !snap.entities.some((e) => e.entity_id === selected)) {
      if (changed("detail", "none")) {
        panel.removeAttribute("data-status");
        panel.innerHTML = `<div class="empty"><strong>Nothing selected</strong><span>Click a tile to see what that user or host has been doing. When an incident appears it opens here by itself.</span></div>`;
      }
      return;
    }
    const now = Date.now();
    const known = about(selected);
    const recent = [...seenSteps.values()].some((at) => now - at < 6600);
    if (!changed("detail", [known, activity, [...adding], pinned]) && !recent) return;
    const { entity, incident, ignored, pending } = known;
    panel.dataset.status = entity.status;

    let story = "";
    if (incident) {
      story = `<p class="outcome">${esc(outcome(incident))}</p>
        ${incident.recommended_action ? `<p class="next"><b>Next step.</b> ${esc(incident.recommended_action)}</p>` : ""}
        <h4>The chain</h4>${chainHtml(incident, now)}
        ${incident.context_used ? `<p class="looked"><b>Before its latest decision the agent looked up, in Lightning Tables:</b> ${esc(incident.context_used)}</p>` : ""}
        ${intelHtml(incident)}`;
    } else if (pending.length) {
      story = `<p class="outcome">Flagged at ${esc(pending[0].office_clock)}: ${esc(sentence(pending[0].evidence).toLowerCase())}. The agent is deciding.</p>`;
    } else if (ignored) {
      story = `<p class="outcome">Flagged ${ignored.count > 1 ? `${ignored.count} times` : "once"}, explained every time.</p>
        <p><b>${esc(ignored.office_clock)}.</b> ${esc(sentence(ignored.evidence))}.</p><p class="looked">${esc(ignored.reason || "")}</p>`;
    } else {
      story = `<p class="outcome">Nothing flagged this morning.</p>`;
    }
    const scroll = panel.scrollTop;
    panel.innerHTML = `
      <div class="detail-head">
        <div><div class="who">${esc(entity.display_name)}</div><div class="meta">${esc(metaOf(entity))}</div></div>
        <div class="badge" data-status="${esc(entity.status)}">${esc(STATUS_WORD[entity.status] || entity.status)}</div>
      </div>
      ${pinned && snap.incidents.length && snap.incidents[0].entity_id !== selected ? `<p class="follow">You picked this one. <button id="follow">Go back to the most urgent</button></p>` : ""}
      <div class="detail-body">
        ${story}
        ${activityHtml(entity)}
        ${entity.expected_behaviour ? `<p class="expected"><b>What the profile expects:</b> ${esc(entity.expected_behaviour)}</p>` : ""}
      </div>`;
    panel.scrollTop = scroll;
  }

  // ---- selecting, and the key lookup behind the chart ----------------------------------

  async function loadActivity() {
    const entityId = selected;
    if (!entityId) return;
    try {
      const response = await fetch(`/api/entity/${encodeURIComponent(entityId)}/activity`);
      const body = await response.json();
      if (entityId !== selected) return;  // the person moved on while this was in flight
      activity = response.ok ? body : { entity_id: entityId, error: body.error || "Could not load the activity." };
    } catch (error) {
      if (entityId === selected) activity = { entity_id: entityId, error: "Could not reach the dashboard server." };
    }
  }
  function watchActivity() {
    clearInterval(activityTimer);
    loadActivity();
    activityTimer = setInterval(loadActivity, ACTIVITY_EVERY_MS);
  }
  function select(entityId, byPerson) {
    if (byPerson) pinned = true;
    if (entityId === selected) return;
    selected = entityId;
    activity = null;
    watchActivity();
    if (snapshot) draw(snapshot);
  }

  function draw(snap) {
    snapshot = snap;
    noteSteps(snap);
    const before = selected;
    drawTop(snap);
    drawDetail(snap);       // may move the selection to the most urgent incident
    if (selected !== before) { activity = null; watchActivity(); }
    drawGrid(snap);
    drawLists(snap);
    firstDraw = false;
  }

  // ---- events -----------------------------------------------------------------------

  const tip = $("tip");
  function showTip(tile) {
    const entity = snapshot && snapshot.entities.find((e) => e.entity_id === tile.dataset.entity);
    if (!entity) return;
    tip.innerHTML = `<b>${esc(entity.display_name)}</b><span>${esc(metaOf(entity))}</span><br>${esc(STATUS_WORD[entity.status])}. ${esc(latestLine(entity.entity_id))}`;
    tip.hidden = false;
    const box = tile.getBoundingClientRect();
    const width = tip.offsetWidth, height = tip.offsetHeight;
    tip.style.left = `${Math.max(8, Math.min(window.innerWidth - width - 8, box.left + box.width / 2 - width / 2))}px`;
    tip.style.top = `${box.top - height - 8 < 8 ? box.bottom + 8 : box.top - height - 8}px`;
  }
  document.addEventListener("mouseover", (event) => { const tile = event.target.closest(".grid .tile"); if (tile) showTip(tile); });
  document.addEventListener("mouseout", (event) => { if (event.target.closest(".grid .tile")) tip.hidden = true; });
  document.addEventListener("focusin", (event) => { const tile = event.target.closest(".grid .tile"); if (tile) showTip(tile); });
  document.addEventListener("focusout", () => { tip.hidden = true; });

  document.addEventListener("click", async (event) => {
    const chip = event.target.closest(".chip");
    if (chip) { filter = filter === chip.dataset.status ? "all" : chip.dataset.status; draw(snapshot); return; }
    const picker = event.target.closest("[data-entity]");
    if (picker) { tip.hidden = true; select(picker.dataset.entity, true); draw(snapshot); return; }
    if (event.target.id === "follow") { pinned = false; draw(snapshot); return; }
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
