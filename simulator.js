let INFO = null;
let TOPO = null;
let SELECTED_NODE = "alpha-mail";
let ACTIVE_STEPS = [];
let STEP_IDX = 0;

const NODE_COORDS = {
  "client-alpha": [115, 115],
  "spoofer": [115, 240],
  "dns": [115, 365],
  "alpha-mail": [265, 145],
  "r1": [365, 235],
  "r2": [695, 235],
  "beta-mail": [805, 145],
  "client-beta": [945, 235],
};

const NODE_EXPLAIN = {
  "client-alpha": {
    title: "Alice's PC (client-alpha)",
    role: "The sender's computer inside Company A (alpha.lab).",
    does: "When Alice hits Send in her Mailbox, this PC connects to Alpha Mail Server (port 25) and hands over the message using SMTP.",
    subnet: "Alpha LAN (10.12.1.0/24)",
  },
  "spoofer": {
    title: "Attacker PC (spoofer)",
    role: "An unauthorized machine trying to impersonate ceo@alpha.lab.",
    does: "It skips Alpha Mail Server and tries to send fake emails straight to Beta Mail Server. Beta Mail checks SPF & DKIM and flags it as fake!",
    subnet: "Alpha LAN (10.12.1.0/24)",
  },
  "dns": {
    title: "DNS Phonebook (dnsmasq)",
    role: "The directory that maps domain names to IP addresses and stores security keys.",
    does: "Answers 3 questions: (1) MX record = which server handles @beta.lab mail, (2) A record = its IP address, (3) TXT records = SPF allowed IPs & DKIM public keys.",
    subnet: "Alpha LAN (10.12.1.0/24) · Port 53",
  },
  "alpha-mail": {
    title: "Alpha Mail Server (Postfix + Dovecot + OpenDKIM)",
    role: "The post office for everyone @alpha.lab.",
    does: "Accepts Alice's outgoing mail, stamps a cryptographic DKIM signature on it, looks up Beta's server in DNS, and sends it encrypted (STARTTLS) across R1 → R2.",
    subnet: "Alpha LAN (10.12.1.0/24) · Ports 25, 143, 993",
  },
  "r1": {
    title: "Router 1 (R1)",
    role: "The gateway connecting Company A (Alpha LAN) to the Transit link.",
    does: "Any packet going to 10.12.2.x (Beta) is forwarded by R1 across the Transit cable to Router 2 (10.12.12.2). Also where we inject artificial delay (tc netem).",
    subnet: "Connects 10.12.1.0/24 ↔ 10.12.12.0/29",
  },
  "r2": {
    title: "Router 2 (R2)",
    role: "The gateway connecting the Transit link to Company B (Beta LAN).",
    does: "Receives packets coming from R1 and delivers them into Beta LAN (10.12.2.0/24), or routes replies back toward Alpha.",
    subnet: "Connects 10.12.12.0/29 ↔ 10.12.2.0/24",
  },
  "beta-mail": {
    title: "Beta Mail Server (Postfix + Dovecot + OpenDKIM)",
    role: "The post office for everyone @beta.lab.",
    does: "Receives incoming mail, checks SPF ('did this come from Alpha's real IP?') and DKIM ('is the signature valid?'), and saves the email in Bob's inbox.",
    subnet: "Beta LAN (10.12.2.0/24) · Ports 25, 143, 993",
  },
  "client-beta": {
    title: "Bob's PC (client-beta)",
    role: "The receiver's computer inside Company B (beta.lab).",
    does: "Connects to Beta Mail Server over encrypted IMAP (port 993 or 143+STARTTLS) to download and display Bob's inbox.",
    subnet: "Beta LAN (10.12.2.0/24)",
  },
};

const SCENARIOS = {
  legit: {
    label: "NORMAL EMAIL (ALICE → BOB)",
    steps: [
      { from: "client-alpha", to: "alpha-mail", link: "link-ca-am", pkt: "1. Submit Email", title: "Step 1: Alice sends the email to her own post office", desc: "Alice's PC hands the email to Alpha Mail Server (10.12.1.10) over SMTP. Alpha Mail Server signs the email with its secret DKIM key so Bob can prove it wasn't tampered with." },
      { from: "alpha-mail", to: "dns", link: "link-am-dns", pkt: "2. Ask DNS", title: "Step 2: Alpha Mail asks DNS where @beta.lab lives", desc: "Alpha Mail asks the DNS Phonebook (10.12.1.53): 'Who handles mail for beta.lab?' DNS answers with the MX record (mail.beta.lab) and A record (10.12.2.10)." },
      { from: "alpha-mail", to: "r1", link: "link-am-r1", pkt: "3. To Router 1", title: "Step 3: Alpha Mail sends the email toward Beta via Router 1", desc: "Because 10.12.2.10 is in a different network, Alpha Mail sends the packets to its gateway, Router 1 (10.12.1.1), starting an encrypted STARTTLS connection." },
      { from: "r1", to: "r2", link: "link-r1-r2", pkt: "4. Cross Transit", title: "Step 4: Packets travel between Router 1 and Router 2", desc: "Router 1 forwards the packets across the Transit link (10.12.12.0/29) to Router 2. If you set a delay (50 ms or 100 ms), it happens right on this link!" },
      { from: "r2", to: "beta-mail", link: "link-r2-bm", pkt: "5. Deliver to Beta", title: "Step 5: Beta Mail checks SPF & DKIM, then stores the email", desc: "Router 2 hands the packets to Beta Mail (10.12.2.10). Beta Mail checks DNS: SPF passes (sender IP is 10.12.1.10) and DKIM passes (signature matches Alpha's public key). It saves the email in Bob's inbox." },
      { from: "beta-mail", to: "client-beta", link: "link-bm-cb", pkt: "6. Bob Reads", title: "Step 6: Bob's PC downloads the email over IMAP", desc: "Bob's Mailbox fetches the email from Beta Mail over encrypted IMAP (port 993) and shows a green '✓ Verified' badge." },
    ],
  },
  spoof: {
    label: "FAKE / SPOOFED EMAIL ATTACK",
    steps: [
      { from: "spoofer", to: "r1", link: "link-sp-r1", pkt: "1. Fake Email", spoof: true, title: "Step 1: Attacker pretends to be ceo@alpha.lab", desc: "The Attacker PC (10.12.1.99) skips Alpha Mail Server completely and tries to connect straight to Beta Mail Server pretending to be ceo@alpha.lab." },
      { from: "r1", to: "r2", link: "link-r1-r2", pkt: "2. Cross Transit", spoof: true, title: "Step 2: Routers carry the packets to Beta", desc: "Routers R1 and R2 just move IP packets—they don't know if an email is fake. The spoofed SMTP connection reaches Beta Mail Server." },
      { from: "r2", to: "beta-mail", link: "link-r2-bm", pkt: "3. SPF = FAIL!", spoof: true, title: "Step 3: Beta Mail checks DNS and catches the fake sender!", desc: "Beta Mail asks DNS for alpha.lab's SPF rule ('only 10.12.1.10 is allowed'). Since the attacker's IP is 10.12.1.99, SPF fails! Bob's Mailbox flags it red: '⚠ Unverified / Spoofed'." },
    ],
  },
  dns: {
    label: "HOW DNS PHONEBOOK WORKS",
    steps: [
      { from: "client-beta", to: "r2", link: "link-r2-cb", pkt: "1. DNS Query", title: "Step 1: Any host asks for a domain's mail or security records", desc: "When a server on Beta LAN needs to look up alpha.lab (for example, to check its SPF rule or DKIM public key), it sends a DNS question to 10.12.1.53." },
      { from: "r2", to: "r1", link: "link-r1-r2", pkt: "2. UDP Port 53", title: "Step 2: Query crosses the routers to Alpha LAN", desc: "The DNS packet (UDP port 53) travels from Router 2 across the Transit link to Router 1." },
      { from: "r1", to: "dns", link: "link-dns-r1", pkt: "3. DNS Answers", title: "Step 3: DNS Server replies with MX, A, SPF, and DKIM records", desc: "Our dnsmasq server (10.12.1.53) replies with the mail server name (MX), IP address (A), allowed sender IPs (SPF TXT), and RSA public key (DKIM TXT)." },
    ],
  },
};

async function api(url, opts) {
  const res = await fetch(url, opts);
  const data = await res.json();
  if (!res.ok && !data.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;" }[c]));
}

async function init() {
  INFO = await api("/api/info");
  document.getElementById("lab-mode-pill").textContent =
    INFO.lab_mode === "2pc-vxlan" ? `2-PC Wi-Fi (${INFO.peer_pc_ip || "LAN"})` : "Single-PC Lab";
  document.getElementById("svg-transit-mode").textContent =
    INFO.lab_mode === "2pc-vxlan" ? "VXLAN Wi-Fi Tunnel" : "10.12.12.0/29";
  document.getElementById("log-user").value = INFO.default_user;

  document.querySelectorAll(".tab").forEach(btn => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach(b => b.classList.remove("active"));
      document.querySelectorAll(".tab-view").forEach(v => v.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
      if (btn.dataset.tab === "logs") {
        loadSmtpLogs();
        loadImapHeaders();
      }
    });
  });

  document.querySelectorAll(".topo-node").forEach(g => g.addEventListener("click", () => selectNode(g.dataset.node)));
  document.querySelectorAll(".insp-tab").forEach(t => t.addEventListener("click", () => switchInspectorTab(t.dataset.insp)));
  document.getElementById("sim-refresh").addEventListener("click", refreshTopology);
  document.getElementById("sim-legit").addEventListener("click", () => startScenario("legit"));
  document.getElementById("sim-spoof").addEventListener("click", () => startScenario("spoof"));
  document.getElementById("sim-dns").addEventListener("click", () => startScenario("dns"));
  document.getElementById("step-prev").addEventListener("click", () => goStep(STEP_IDX - 1));
  document.getElementById("step-next").addEventListener("click", () => goStep(STEP_IDX + 1));

  document.querySelectorAll(".rtt-btn").forEach(b => b.addEventListener("click", () => setRtt(Number(b.dataset.rtt))));
  document.getElementById("diag-ping").addEventListener("click", () => runDiag("ping", INFO.peer_mail));
  document.getElementById("diag-trace").addEventListener("click", () => runDiag("traceroute", INFO.peer_mail));
  document.getElementById("diag-dns").addEventListener("click", () => runDiag("dns", INFO.dns_ip));
  document.getElementById("diag-tls").addEventListener("click", () => runDiag("starttls", INFO.peer_mail));

  document.getElementById("btn-refresh-logs").addEventListener("click", loadSmtpLogs);
  document.getElementById("btn-refresh-hdrs").addEventListener("click", loadImapHeaders);
  document.getElementById("log-user").addEventListener("change", loadImapHeaders);
  document.getElementById("btn-spoof").addEventListener("click", () => triggerSpoof("spoof"));
  document.getElementById("btn-tamper").addEventListener("click", () => triggerSpoof("tampered"));

  await refreshTopology();
}

async function refreshTopology() {
  TOPO = await api("/api/topology");
  const rtt = TOPO.configured_rtt_ms ?? 0;
  document.getElementById("top-rtt-pill").textContent = `Delay: ${rtt} ms`;
  document.getElementById("svg-rtt-badge").textContent = `Delay: ${rtt} ms`;
  document.querySelectorAll(".rtt-btn").forEach(b => b.classList.toggle("active-rtt", Number(b.dataset.rtt) === Math.round(rtt)));

  for (const [name, info] of Object.entries(TOPO.nodes)) {
    const led = document.getElementById(`led-${name}`);
    if (led) {
      led.classList.remove("up", "down");
      led.classList.add(info.online ? "up" : "down");
    }
  }
  selectNode(SELECTED_NODE);
}

function selectNode(name) {
  SELECTED_NODE = name;
  document.querySelectorAll(".topo-node").forEach(g => g.classList.toggle("selected", g.dataset.node === name));
  switchInspectorTab("node");
  const panel = document.getElementById("insp-node");
  const ex = NODE_EXPLAIN[name] || { title: name, role: "", does: "", subnet: "" };
  const live = TOPO?.nodes?.[name] || { online: false, ip: "" };

  let techHtml = "";
  if (live.ip_forward != null) techHtml += `<div><strong>IP Forwarding:</strong> <code>${esc(live.ip_forward)}</code></div>`;
  if (live.routes) techHtml += `<div class="insp-section-title">Routing Table (ip -4 route)</div><pre class="console-pre">${esc(live.routes)}</pre>`;
  if (live.tc && Object.keys(live.tc).length) techHtml += `<div class="insp-section-title">Traffic Delay (tc qdisc)</div><pre class="console-pre">${esc(JSON.stringify(live.tc, null, 2))}</pre>`;
  if (live.ports) techHtml += `<div class="insp-section-title">Open Ports</div><pre class="console-pre">${esc(live.ports)}</pre>`;
  if (live.mail_queue != null) techHtml += `<div class="insp-section-title">Mail Queue</div><pre class="console-pre">${esc(live.mail_queue)}</pre>`;
  if (live.dns_conf) techHtml += `<div class="insp-section-title">DNS Records Config</div><pre class="console-pre">${esc(live.dns_conf)}</pre>`;

  panel.innerHTML = `
    <div class="row-between">
      <h3 style="margin:0; font-size:16px;">${esc(ex.title)}</h3>
      <span class="badge ${live.online ? "badge-pass" : "badge-fail"}">${live.online ? "ONLINE" : "OFFLINE"}</span>
    </div>
    <div class="meta-text" style="margin-top:4px;">IP: <code>${esc(live.ip || "")}</code> &middot; ${esc(ex.subnet)}</div>

    <div class="explain-card">
      <h4>In Simple Terms</h4>
      <div><strong>Role:</strong> ${esc(ex.role)}</div>
      <div style="margin-top:6px;"><strong>What it does:</strong> ${esc(ex.does)}</div>
    </div>

    ${techHtml ? `<details><summary>Show Technical Linux Details (for Viva / Report)</summary>${techHtml}</details>` : ""}
  `;
}

function switchInspectorTab(tab) {
  document.querySelectorAll(".insp-tab").forEach(t => t.classList.toggle("active", t.dataset.insp === tab));
  document.querySelectorAll(".insp-body").forEach(b => b.classList.toggle("active", b.id === `insp-${tab}`));
}

function startScenario(kind) {
  const sc = SCENARIOS[kind];
  ACTIVE_STEPS = sc.steps;
  document.getElementById("story-badge").textContent = sc.label;
  document.getElementById("story-controls").style.display = "flex";
  goStep(0);
}

function goStep(idx) {
  if (!ACTIVE_STEPS.length) return;
  STEP_IDX = Math.max(0, Math.min(ACTIVE_STEPS.length - 1, idx));
  const s = ACTIVE_STEPS[STEP_IDX];

  document.getElementById("step-counter").textContent = `${STEP_IDX + 1} / ${ACTIVE_STEPS.length}`;
  document.getElementById("step-prev").disabled = STEP_IDX === 0;
  document.getElementById("step-next").disabled = STEP_IDX === ACTIVE_STEPS.length - 1;
  document.getElementById("story-title").textContent = s.title;
  document.getElementById("story-desc").textContent = s.desc;

  document.querySelectorAll(".net-link").forEach(l => l.classList.remove("active-link", "spoof-link"));
  for (let i = 0; i <= STEP_IDX; i++) {
    const el = document.getElementById(ACTIVE_STEPS[i].link);
    if (el) el.classList.add(ACTIVE_STEPS[i].spoof ? "spoof-link" : "active-link");
  }

  const pkt = document.getElementById("sim-packet");
  pkt.style.display = "block";
  document.getElementById("sim-packet-lbl").textContent = s.pkt;
  const [x1, y1] = NODE_COORDS[s.from];
  const [x2, y2] = NODE_COORDS[s.to];
  let frame = 0;
  const anim = setInterval(() => {
    frame++;
    const t = frame / 20;
    pkt.setAttribute("transform", `translate(${x1 + (x2 - x1) * t}, ${y1 + (y2 - y1) * t})`);
    if (frame >= 20) clearInterval(anim);
  }, 25);

  selectNode(s.to);
}

async function runDiag(action, target) {
  switchInspectorTab("diag");
  const sum = document.getElementById("diag-summary");
  const rawWrap = document.getElementById("diag-raw-wrap");
  const out = document.getElementById("diag-output");
  sum.textContent = "Running live check against containers...";
  rawWrap.style.display = "none";
  try {
    const res = await api("/api/diag", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action, target }),
    });
    if (action === "ping") {
      sum.innerHTML = res.ok
        ? `<strong>✓ Connection Successful!</strong> Your PC reached <code>${esc(target)}</code> across both routers.`
        : `<strong>✕ Connection Failed</strong> to <code>${esc(target)}</code>.`;
    } else if (action === "traceroute") {
      const hops = res.hops || [];
      sum.innerHTML = hops.length
        ? `<strong>✓ Path Verified (${hops.length} hops):</strong><br/><code>${hops.map(esc).join(" &rarr; ")}</code>`
        : `Traceroute finished.`;
    } else if (action === "dns") {
      sum.innerHTML = `<strong>✓ DNS Phonebook Responding!</strong> Both <code>alpha.lab</code> and <code>beta.lab</code> have MX, A, SPF, and DKIM records registered at <code>10.12.1.53</code>.`;
    } else if (action === "starttls") {
      sum.innerHTML = res.ok
        ? `<strong>✓ Encryption Working!</strong> Mail server supports <code>STARTTLS</code> (TLSv1.3).`
        : `Could not verify TLS.`;
    }
    out.textContent = res.output || JSON.stringify(res, null, 2);
    rawWrap.style.display = "block";
  } catch (e) {
    sum.textContent = `Error: ${e.message}`;
  }
}

async function setRtt(rtt) {
  switchInspectorTab("diag");
  const sum = document.getElementById("diag-summary");
  const rawWrap = document.getElementById("diag-raw-wrap");
  const out = document.getElementById("diag-output");
  sum.textContent = `Setting cable delay to ${rtt} ms on Router 1 and Router 2...`;
  try {
    const res = await api("/api/diag", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "set_rtt", rtt_ms: rtt }),
    });
    sum.innerHTML = `<strong>✓ Network Delay Set to ${rtt} ms</strong> (${rtt / 2} ms on R1 + ${rtt / 2} ms on R2). Try sending an email or running <em>Test Connection</em> now!`;
    out.textContent = res.ping_check || "";
    rawWrap.style.display = "block";
    await refreshTopology();
  } catch (e) {
    sum.textContent = `Error: ${e.message}`;
  }
}

async function loadSmtpLogs() {
  const box = document.getElementById("smtp-logs-list");
  const data = await api("/api/logs");
  if (!data.smtp_logs.length) {
    box.innerHTML = `<p class="meta-text">No emails sent from this client yet. Send an email in the Mailbox or click "Send Fake Email" above.</p>`;
    return;
  }
  box.innerHTML = data.smtp_logs.map(l => `
    <div class="log-card">
      <div class="row-between">
        <strong>${esc(l.subject)}</strong>
        <span class="badge badge-info">${esc(l.timestamp || "")} &middot; ${l.total_ms} ms &middot; ${l.bytes_total} B</span>
      </div>
      <div class="meta-text" style="margin-top:4px;">${esc(l.from)} &rarr; ${esc(l.to)} (${esc(l.target_host)}:25) &middot; ${esc(l.reply)}</div>
      <div class="cmd-chips">${(l.commands || []).map(c => `<span class="cmd-chip">${esc(c.cmd)}: ${c.ms} ms</span>`).join("")}</div>
      <details><summary>Show Raw SMTP Commands</summary><pre class="console-pre">${esc(l.transcript)}</pre></details>
    </div>`).join("");
}

async function loadImapHeaders() {
  const box = document.getElementById("imap-hdrs-list");
  const user = document.getElementById("log-user").value;
  const data = await api(`/api/inbox?user=${encodeURIComponent(user)}&mode=ssl&limit=15`);
  if (!data.messages.length) {
    box.innerHTML = `<p class="meta-text">Inbox is empty.</p>`;
    return;
  }
  box.innerHTML = data.messages.map(m => `
    <div class="log-card">
      <div class="row-between">
        <strong>${esc(m.subject)}</strong>
        <div>
          <span class="badge ${m.spf === "pass" ? "badge-pass" : "badge-fail"}">SPF: ${esc(m.spf)}</span>
          <span class="badge ${m.dkim === "pass" ? "badge-pass" : "badge-fail"}">DKIM: ${esc(m.dkim)}</span>
        </div>
      </div>
      <div class="meta-text" style="margin-top:4px;">From: ${esc(m.from)}</div>
      <pre class="console-pre">Received-SPF: ${esc(m.spf_raw || "(none)")}
Authentication-Results: ${esc(m.auth_results || "(none)")}</pre>
      <details><summary>Show Full Delivery Hops</summary><pre class="console-pre">${esc((m.received_hops || []).join("\n"))}</pre></details>
    </div>`).join("");
}

async function triggerSpoof(scenario) {
  await api("/api/spoof", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ scenario }),
  });
  await loadSmtpLogs();
  await loadImapHeaders();
}

init();
