let INFO = null;
let INBOX = [];
let SENT = [];
let FOLDER = "inbox";
let SELECTED_KEY = null;

async function api(url, opts) {
  const res = await fetch(url, opts);
  const data = await res.json();
  if (!res.ok && !data.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;" }[c]));
}

function showToast(msg) {
  const t = document.getElementById("toast");
  t.textContent = msg;
  t.classList.remove("hidden");
  setTimeout(() => t.classList.add("hidden"), 3200);
}

function formatShortDate(d) {
  if (!d) return "";
  const dt = new Date(d);
  if (isNaN(dt)) return d.slice(0, 16);
  return dt.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

function trustStatus(m) {
  const spf = (m.spf || "none").toLowerCase();
  const dkim = (m.dkim || "none").toLowerCase();
  if (spf === "pass" && dkim === "pass") {
    return { ok: true, label: "Verified", detail: "Verified sender — passed SPF & DKIM checks." };
  }
  if (spf === "fail" || dkim === "fail") {
    return { ok: false, label: "Unverified / Spoofed", detail: "Warning: Sender failed security verification (SPF/DKIM). Treat with caution." };
  }
  return { ok: null, label: "", detail: "" };
}

async function init() {
  INFO = await api("/api/info");
  const isBeta = INFO.role === "beta";
  document.body.className = isBeta ? "theme-beta" : "theme-alpha";
  document.title = isBeta ? "Beta Mail" : "Alpha Mail";
  document.getElementById("logo-dot").textContent = isBeta ? "B" : "A";
  document.getElementById("brand-name").textContent = isBeta ? "Beta Mail" : "Alpha Mail";
  document.getElementById("account-select").value = INFO.default_user;
  updateCurrentEmailLabel();

  document.getElementById("btn-refresh").addEventListener("click", () => loadInbox());
  document.getElementById("search-input").addEventListener("input", renderList);
  document.getElementById("account-select").addEventListener("change", () => {
    updateCurrentEmailLabel();
    loadInbox();
  });

  document.querySelectorAll(".folder-btn").forEach(b => {
    b.addEventListener("click", () => {
      document.querySelectorAll(".folder-btn").forEach(x => x.classList.remove("active"));
      b.classList.add("active");
      FOLDER = b.dataset.folder;
      renderList();
    });
  });

  document.getElementById("btn-compose").addEventListener("click", () => openCompose());
  document.getElementById("btn-close-compose").addEventListener("click", closeCompose);
  document.getElementById("btn-cancel-compose").addEventListener("click", closeCompose);
  document.getElementById("compose-form").addEventListener("submit", handleSend);

  await loadInbox();
  setInterval(() => loadInbox(true), 4000);
}

function currentUser() {
  return document.getElementById("account-select").value;
}

function currentEmail() {
  return `${currentUser()}@${INFO.domain}`;
}

function updateCurrentEmailLabel() {
  const emailAddr = currentEmail();
  document.getElementById("brand-email").textContent = emailAddr;
  document.getElementById("cmp-from-text").textContent = emailAddr;
}

function openCompose(to = "", subject = "", body = "") {
  document.getElementById("cmp-from-text").textContent = currentEmail();
  document.getElementById("cmp-to").value = to || INFO.default_rcpt;
  document.getElementById("cmp-subject").value = subject;
  document.getElementById("cmp-body").value = body;
  document.getElementById("compose-modal").classList.remove("hidden");
  document.getElementById(subject ? "cmp-body" : "cmp-subject").focus();
}

function closeCompose() {
  document.getElementById("compose-modal").classList.add("hidden");
}

async function loadInbox(silent = false) {
  const note = document.getElementById("sync-note");
  if (!silent) note.textContent = "Syncing...";
  try {
    const data = await api(`/api/inbox?user=${encodeURIComponent(currentUser())}&mode=ssl`);
    INBOX = data.messages;
    document.getElementById("inbox-count").textContent = data.count;
    note.textContent = `Synced ${new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })}`;
    renderList();
  } catch (e) {
    note.textContent = "Sync error";
  }
}

function renderList() {
  const q = document.getElementById("search-input").value.trim().toLowerCase();
  const isInbox = FOLDER === "inbox";
  document.getElementById("folder-title").textContent = isInbox ? "Inbox" : "Sent";

  const src = isInbox ? INBOX : SENT;
  const items = q
    ? src.filter(m => `${m.from} ${m.to} ${m.subject} ${m.body}`.toLowerCase().includes(q))
    : src;

  document.getElementById("list-meta").textContent = `${items.length} message${items.length === 1 ? "" : "s"}`;
  const list = document.getElementById("mail-list");

  if (!items.length) {
    list.innerHTML = `<div style="padding:32px; text-align:center; color:#64748b; font-size:13.5px;">No messages here yet.</div>`;
    return;
  }

  list.innerHTML = items.map((m, i) => {
    const key = `${FOLDER}:${m.id || m.token || i}`;
    const sel = key === SELECTED_KEY ? "selected" : "";
    const trust = isInbox ? trustStatus(m) : { ok: null, label: "" };
    const pill = trust.label
      ? `<span class="trust-pill ${trust.ok ? "trust-ok" : "trust-warn"}">${trust.ok ? "✓ " : "⚠ "}${esc(trust.label)}</span>`
      : "";

    return `
      <div class="mail-item ${sel}" data-idx="${i}" data-key="${esc(key)}">
        <div class="mail-item-top">
          <span class="mail-sender">${esc(isInbox ? m.from : `To: ${m.to}`)}</span>
          <span class="mail-date">${esc(formatShortDate(m.date))}</span>
        </div>
        <div class="mail-subject">${esc(m.subject)}</div>
        <div class="mail-snippet">${esc(m.snippet || (m.body || "").slice(0, 90))}</div>
        ${pill}
      </div>`;
  }).join("");

  list.querySelectorAll(".mail-item").forEach(row => {
    row.addEventListener("click", () => {
      SELECTED_KEY = row.dataset.key;
      renderList();
      renderMessage(items[Number(row.dataset.idx)], isInbox);
    });
  });
}

function renderMessage(m, isInbox) {
  const pane = document.getElementById("read-pane");
  const sender = isInbox ? m.from : m.from;
  const initial = (sender.replace(/[^a-zA-Z0-9]/g, "")[0] || "M").toUpperCase();
  const trust = isInbox ? trustStatus(m) : { ok: null };

  const banner = trust.detail
    ? `<div class="trust-banner ${trust.ok ? "ok" : "warn"}">${trust.ok ? "✓ " : "⚠ "}${esc(trust.detail)}</div>`
    : "";

  const replyBtn = isInbox
    ? `<button id="btn-reply" class="btn btn-ghost">Reply</button>`
    : "";

  pane.innerHTML = `
    <div class="email-sheet">
      <h1 class="email-subject">${esc(m.subject)}</h1>
      <div class="email-meta-bar">
        <div class="sender-block">
          <div class="avatar">${esc(initial)}</div>
          <div>
            <div class="sender-line">${esc(m.from)}</div>
            <div class="rcpt-line">To: ${esc(m.to)} &middot; ${esc(formatShortDate(m.date))}</div>
          </div>
        </div>
        ${replyBtn}
      </div>
      ${banner}
      <div class="email-body">${esc(m.body)}</div>
    </div>`;

  if (isInbox) {
    document.getElementById("btn-reply").addEventListener("click", () => {
      const addr = (m.from.match(/[\w.+-]+@[\w.-]+/) || [INFO.default_rcpt])[0];
      const subj = m.subject.startsWith("Re:") ? m.subject : `Re: ${m.subject}`;
      const quoted = `\n\n--- On ${formatShortDate(m.date)}, ${m.from} wrote:\n${m.body}`;
      openCompose(addr, subj, quoted);
    });
  }
}

async function handleSend(e) {
  e.preventDefault();
  const btn = document.getElementById("btn-send");
  btn.disabled = true;
  btn.textContent = "Sending...";
  const payload = {
    mail_from: currentEmail(),
    rcpt: document.getElementById("cmp-to").value.trim(),
    subject: document.getElementById("cmp-subject").value.trim(),
    body: document.getElementById("cmp-body").value,
    starttls: true,
    target_mode: "local_mta",
  };
  try {
    const res = await api("/api/send", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    SENT.unshift({
      from: payload.mail_from,
      to: payload.rcpt,
      subject: payload.subject,
      body: payload.body,
      snippet: payload.body.slice(0, 90),
      date: new Date().toISOString(),
      token: res.token,
    });
    document.getElementById("sent-count").textContent = SENT.length;
    closeCompose();
    showToast(`Email sent to ${payload.rcpt}`);
    setTimeout(() => loadInbox(true), 1200);
  } catch (err) {
    showToast(`Could not send: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = "Send";
  }
}

init();
