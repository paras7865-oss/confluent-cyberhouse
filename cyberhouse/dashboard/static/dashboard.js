// Cyberhouse dashboard: draws the snapshots the server pushes over /ws. No framework, no build step.
(function () {
  "use strict";

  const STAGES = ["Credential Access", "Initial Access", "Persistence", "Defense Evasion", "Discovery",
                  "Lateral Movement", "Command and Control", "Exfiltration"];
  const VERDICT_TEXT = {
    IGNORE: "Ignore",
    WATCH: "Watch",
    ESCALATE_SOC: "Escalate to the SOC",
    RECOMMEND_CONTAIN: "Recommend containment",
  };
  const $ = (id) => document.getElementById(id);
  const drawn = {};  // last drawn signature per panel, so unchanged panels are left alone
  let freshUntil = {};  // mark key -> time until which it is outlined as new

  function esc(value) {
    return String(value == null ? "" : value).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  function changed(panel, data) {
    const signature = JSON.stringify(data);
    if (drawn[panel] === signature) return false;
    drawn[panel] = signature;
    return true;
  }

  function drawTop(snap) {
    $("clock").textContent = snap.office_clock || "--:--";
    for (const meter of document.querySelectorAll(".feed-meter")) {
      const source = (snap.sources || {})[meter.dataset.source] || { per_second: 0 };
      meter.querySelector("b").textContent = Math.round(source.per_second);
      meter.dataset.flowing = source.per_second > 0 ? "true" : "false";
    }
    const link = $("link");
    const error = snap.connection_error;
    link.dataset.state = snap.live ? "live" : error ? "down" : "waiting";
    $("link-text").textContent = snap.live ? (snap.mock ? "Demo feed" : "Live") : error ? "Feed down" : "Waiting for logs";
    const alert = $("alert");
    alert.hidden = !error || snap.live;
    if (error) alert.textContent = error.detail;
  }

  function markHtml(entityId, mark, now, firstDraw) {
    const decision = mark.decision || "PENDING";
    const key = entityId + "|" + mark.office_clock + "|" + mark.signals + "|" + decision;
    if (!(key in freshUntil)) freshUntil[key] = firstDraw ? 0 : now + 4000;  // marks already there on load are not news
    const fresh = freshUntil[key] > now ? " fresh" : "";
    const title = (mark.signals || "") + (mark.decision ? ": " + (VERDICT_TEXT[mark.decision] || mark.decision) : ": with the agent");
    return `<span class="mark${fresh}" data-decision="${esc(decision)}" title="${esc(title)}">${esc(mark.office_clock)}</span>`;
  }

  function drawBoard(snap) {
    const now = Date.now();
    const anyFresh = Object.values(freshUntil).some((until) => until > now - 500);
    if (!changed("board", snap.entities) && !anyFresh) return;
    if (!snap.entities.length) return;
    const firstDraw = !drawn.boardOnce;
    const rows = snap.entities.map((entity) => {
      const profile = entity.profile || {};
      const cells = new Array(STAGES.length + 1).fill("");
      for (const mark of entity.marks) {
        const column = mark.decision && mark.decision !== "IGNORE" ? STAGES.indexOf(mark.attack_stage) + 1 : 0;
        cells[Math.max(column, 0)] += markHtml(entity.entity_id, mark, now, firstDraw);
      }
      const meta = [profile.entity_type === "host" ? entity.entity_id : (profile.entity_type || "").replace("_", " "),
                    profile.department, profile.criticality ? profile.criticality + " criticality" : ""].filter(Boolean).join(", ");
      return `<tr data-worst="${esc(entity.worst_decision || "")}">
        <th scope="row"><span class="entity-name">${esc(profile.display_name || entity.entity_id)}</span><span class="entity-meta">${esc(meta)}</span></th>
        ${cells.map((html, index) => `<td class="${index === 0 ? "calm-cell" : ""}">${html}</td>`).join("")}
      </tr>`;
    });
    $("board-body").innerHTML = rows.join("");
    drawn.boardOnce = true;
  }

  function drawVerdicts(snap) {
    const show = snap.reveal.actions;
    $("verdicts-locked").hidden = show;
    $("verdict-list").hidden = !show;
    $("tally").hidden = !show;
    if (!show) return;
    for (const cell of document.querySelectorAll("#tally div")) {
      cell.querySelector("dd").textContent = snap.tally[cell.dataset.decision] || 0;
    }
    if (!changed("verdicts", snap.actions)) return;
    $("verdict-list").innerHTML = snap.actions.map((action) => `
      <li data-decision="${esc(action.decision)}">
        <div class="line1"><span class="who">${esc(action.display_name || action.entity_id)}</span><span class="when">${esc(action.office_clock)}</span></div>
        <div class="verdict">${esc(VERDICT_TEXT[action.decision] || action.decision || "No decision parsed")}${action.attack_stage && action.attack_stage !== "None" ? ": " + esc(action.attack_stage.toLowerCase()) : ""}</div>
        <p class="why">${esc(action.reason || action.raw_response || "")}</p>
        ${action.recommended_action ? `<p class="next"><b>Next step.</b> ${esc(action.recommended_action)}</p>` : ""}
      </li>`).join("");
  }

  function evidence(signal) {
    const parts = [];
    const names = String(signal.signals || "");
    if (names.includes("API_KEY_CREATED")) parts.push("new API key");
    if (names.includes("ROLE_GRANTED")) parts.push("role granted");
    if (names.includes("AUDIT_LOGGING_DISABLED")) parts.push("audit logging switched off");
    if (signal.login_failures) parts.push(`${signal.login_failures} failed logins`);
    if (signal.mfa_denied) parts.push(`${signal.mfa_denied} denied MFA prompts`);
    if (signal.login_country) parts.push(`login from ${signal.login_country} on ${signal.login_device || "no device"}`);
    if (signal.download_mb >= 100) parts.push(`${Math.round(signal.download_mb)} MB downloaded`);
    if (signal.distinct_internal_dsts > 3) parts.push(`${signal.distinct_internal_dsts} internal hosts tried`);
    if (signal.distinct_dst_ports > 5) parts.push(`${signal.distinct_dst_ports} ports`);
    if (signal.denied_connections) parts.push(`${signal.denied_connections} connections denied`);
    if (signal.mb_out_external >= 500) parts.push(`${Math.round(signal.mb_out_external)} MB out to ${signal.top_external_dst || "external hosts"}`);
    if (signal.threat_hits) parts.push(`${signal.threat_hits} threat signature hit`);
    return parts.join("; ") || "see signals";
  }

  function soFar(signal) {
    const parts = [];
    if (signal.login_failures_so_far) parts.push(`${signal.login_failures_so_far} failed logins`);
    if (signal.mfa_denied_so_far) parts.push(`${signal.mfa_denied_so_far} MFA denials`);
    if (signal.iam_changes_so_far) parts.push(`${signal.iam_changes_so_far} IAM changes`);
    if (signal.denied_connections_so_far) parts.push(`${signal.denied_connections_so_far} denied connections`);
    if (signal.threat_hits_so_far) parts.push(`${signal.threat_hits_so_far} threat hits`);
    return parts.join("; ") || "nothing earlier";
  }

  function drawSignals(snap) {
    const show = snap.reveal.signals;
    $("flagged-locked").hidden = show;
    $("signals").hidden = !show;
    if (!show || !changed("signals", snap.signals)) return;
    $("signals-body").innerHTML = snap.signals.map((signal) => `
      <tr>
        <td>${esc(signal.office_clock)}</td>
        <td>${esc(signal.display_name || signal.entity_id)}</td>
        <td>${String(signal.signals || "").split(", ").map((name) => `<span class="tag">${esc(name.replaceAll("_", " ").toLowerCase())}</span>`).join("")}</td>
        <td>${esc(evidence(signal))}</td>
        <td class="dim">${esc(soFar(signal))}</td>
      </tr>`).join("");
  }

  function draw(snap) {
    drawTop(snap);
    drawBoard(snap);
    drawVerdicts(snap);
    drawSignals(snap);
  }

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
