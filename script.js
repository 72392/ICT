// ══════════════════════════════════
//  Auth helpers (localStorage-based)
// ══════════════════════════════════
const users = JSON.parse(localStorage.getItem('ws_users') || '{}');
let currentUser = JSON.parse(localStorage.getItem('ws_current') || 'null');

function showPage(id) {
  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
  document.getElementById(id).classList.add('active');
}

function showLogin()    { showPage('login-page'); }
function showRegister() { showPage('register-page'); }

function doLogin() {
  const email = document.getElementById('login-email').value.trim();
  const pass  = document.getElementById('login-pass').value;
  const err   = document.getElementById('login-error');
  if (!email || !pass) { showErr(err, 'Please fill in all fields.'); return; }
  if (!users[email] || users[email].pass !== pass) { showErr(err, 'Invalid email or password.'); return; }
  err.classList.remove('active');
  currentUser = { email, name: users[email].name };
  localStorage.setItem('ws_current', JSON.stringify(currentUser));
  enterScanner();
}

function doRegister() {
  const name  = document.getElementById('reg-name').value.trim();
  const email = document.getElementById('reg-email').value.trim();
  const pass  = document.getElementById('reg-pass').value;
  const err   = document.getElementById('reg-error');
  if (!name || !email || !pass) { showErr(err, 'Please fill in all fields.'); return; }
  if (pass.length < 6)          { showErr(err, 'Password must be at least 6 characters.'); return; }
  if (users[email])              { showErr(err, 'Email already registered.'); return; }
  users[email] = { name, pass };
  localStorage.setItem('ws_users', JSON.stringify(users));
  currentUser = { email, name };
  localStorage.setItem('ws_current', JSON.stringify(currentUser));
  err.classList.remove('active');
  enterScanner();
}

function logout() {
  currentUser = null;
  localStorage.removeItem('ws_current');
  showLogin();
}

function enterScanner() {
  document.getElementById('user-avatar').textContent      = currentUser.name[0].toUpperCase();
  document.getElementById('user-name-display').textContent = currentUser.name;
  showPage('scanner-page');
}

function showErr(el, msg) { el.textContent = msg; el.classList.add('active'); }

// On load — restore session
if (currentUser) enterScanner();
else showLogin();


// ══════════════════════════════════
//  Scanner
// ══════════════════════════════════
const STEPS = ['Submitting URL…', 'Waiting for scan…', 'Fetching results…', 'Analyzing headers…', 'Building report…'];
let stepIdx = 0, stepTimer;

function setStep(t) { document.getElementById('loading-step').textContent = t; }

function startScan() {
  const rawUrl = document.getElementById('target-url').value.trim();
  const errBox = document.getElementById('error-box');
  errBox.classList.remove('active');
  document.getElementById('results').style.display = 'none';

  if (!rawUrl) { showErr(errBox, 'Please enter a URL to scan.'); return; }

  let url = rawUrl;
  if (!/^https?:\/\//i.test(url)) url = 'https://' + url;

  try { new URL(url); } catch { showErr(errBox, 'Invalid URL. Try: https://example.com'); return; }

  document.getElementById('scan-btn').disabled = true;
  const loader = document.getElementById('loader');
  loader.classList.add('active');

  stepIdx = 0; setStep(STEPS[0]);
  stepTimer = setInterval(() => { stepIdx = (stepIdx + 1) % STEPS.length; setStep(STEPS[stepIdx]); }, 2200);

  runScan(url);
}

async function runScan(url) {
  const errBox = document.getElementById('error-box');
  try {
    const hostname = new URL(url).hostname;
    const proto    = new URL(url).protocol;

    // 1. urlscan.io submit
    let scanData = null;
    try {
      const submitRes = await fetch('https://urlscan.io/api/v1/scan/', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url, visibility: 'public' })
      });
      const submitJson = await submitRes.json();
      if (submitJson.uuid) {
        await sleep(10000);
        for (let i = 0; i < 6; i++) {
          const res = await fetch(`https://urlscan.io/api/v1/result/${submitJson.uuid}/`);
          if (res.ok) { scanData = await res.json(); break; }
          await sleep(4000);
        }
      }
    } catch (_) {}

    // 2. DNS lookup via Google DoH
    let dnsData = null;
    try {
      const r = await fetch(`https://dns.google/resolve?name=${hostname}&type=A`);
      dnsData = await r.json();
    } catch (_) {}

    // 3. SSL / cert transparency (crt.sh)
    let certData = null;
    try {
      const r = await fetch(`https://crt.sh/?q=${hostname}&output=json`);
      if (r.ok) { const j = await r.json(); certData = j.slice(0, 3); }
    } catch (_) {}

    clearInterval(stepTimer);
    document.getElementById('loader').classList.remove('active');
    document.getElementById('scan-btn').disabled = false;
    renderResults(url, hostname, proto, scanData, dnsData, certData);
  } catch (e) {
    clearInterval(stepTimer);
    document.getElementById('loader').classList.remove('active');
    document.getElementById('scan-btn').disabled = false;
    showErr(errBox, 'Scan failed: ' + e.message);
  }
}

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

function renderResults(url, hostname, proto, scan, dns, cert) {
  const box = document.getElementById('results');

  const isHTTPS = proto === 'https:';
  const ips     = dns?.Answer?.map(a => a.data).filter(ip => /^\d/.test(ip)) || [];

  // Extract from urlscan
  const headers     = scan?.data?.requests?.[0]?.response?.headers || {};
  const httpStatus  = scan?.data?.requests?.[0]?.response?.status || '?';
  const finalUrl    = scan?.page?.url || url;
  const country     = scan?.page?.country || '?';
  const server      = headers?.server || headers?.Server || '?';
  const tech        = scan?.meta?.processors?.tech?.data || [];
  const tlsIssuer   = scan?.page?.tlsIssuer || (isHTTPS ? 'Unknown CA' : 'N/A');
  const tlsValidFrom = scan?.page?.tlsValidFrom ? new Date(scan.page.tlsValidFrom).toLocaleDateString() : '?';
  const tlsValidTo   = scan?.page?.tlsValidTo   ? new Date(scan.page.tlsValidTo).toLocaleDateString()   : '?';

  const certNames = cert?.map(c => c.name_value).join(', ').substring(0, 60) || 'No data';

  // Security header checks
  const secHeaders = {
    'strict-transport-security': 'HSTS',
    'content-security-policy':   'CSP',
    'x-frame-options':           'X-Frame-Options',
    'x-content-type-options':    'X-Content-Type-Options',
    'permissions-policy':        'Permissions-Policy',
    'referrer-policy':           'Referrer-Policy',
  };
  const hLower = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));

  const checks = [];

  // HTTPS check
  checks.push({
    name: 'HTTPS / TLS Encryption',
    status: isHTTPS ? 'pass' : 'fail',
    desc: isHTTPS
      ? `Connection is encrypted. TLS certificate issued by: ${tlsIssuer}. Valid: ${tlsValidFrom} – ${tlsValidTo}`
      : 'Site is served over plain HTTP — data in transit is not encrypted. Upgrade to HTTPS immediately.'
  });

  // Security headers
  for (const [key, label] of Object.entries(secHeaders)) {
    const val = hLower[key];
    checks.push({
      name: label + ' Header',
      status: val ? 'pass' : 'fail',
      desc: val
        ? `Present: ${String(val).substring(0, 80)}`
        : `Missing. This header helps protect against ${
            label === 'CSP'             ? 'XSS & injection attacks'    :
            label === 'X-Frame-Options' ? 'clickjacking'               :
            label === 'HSTS'            ? 'protocol downgrade attacks' :
            'common browser attacks'}.`
    });
  }

  // Server banner
  if (server !== '?' && server !== 'N/A') {
    checks.push({
      name: 'Server Banner Disclosure',
      status: 'warn',
      desc: `Server header exposes: "${server}". Revealing server software version can help attackers target known vulnerabilities.`
    });
  } else {
    checks.push({ name: 'Server Banner Disclosure', status: 'pass', desc: 'Server header is hidden or minimal — good practice.' });
  }

  // HTTP status
  checks.push({
    name: 'HTTP Response Status',
    status: httpStatus >= 200 && httpStatus < 400 ? 'pass' : httpStatus === '?' ? 'info' : 'warn',
    desc: `Response status: ${httpStatus}. ${httpStatus === 200 ? 'Site responded normally.' : httpStatus >= 400 ? 'Site may have issues.' : ''}`
  });

  // DNS
  checks.push({
    name: 'DNS Resolution',
    status: ips.length > 0 ? 'pass' : 'warn',
    desc: ips.length > 0
      ? `Resolved to: ${ips.join(', ')}`
      : 'Could not resolve DNS for this domain. It may not exist or be unreachable.'
  });

  // CDN
  if (ips.length > 1) {
    checks.push({ name: 'CDN / Load Balancing', status: 'info', desc: `Multiple IPs detected (${ips.length}) — site likely uses a CDN or load balancer.` });
  }

  // Certificate transparency
  checks.push({
    name: 'SSL Certificate Transparency',
    status: cert ? 'pass' : 'info',
    desc: cert
      ? `Certificate found in CT logs. Names: ${certNames}`
      : 'No certificate transparency data found. Site may not have an SSL certificate.'
  });

  // Score
  const pass  = checks.filter(c => c.status === 'pass').length;
  const total = checks.filter(c => c.status !== 'info').length;
  const score = Math.round((pass / total) * 100);
  const grade      = score >= 85 ? 'A' : score >= 70 ? 'B' : score >= 50 ? 'C' : 'D';
  const gradeColor = score >= 85 ? 'good' : score >= 70 ? 'warn' : 'bad';
  const scoreText  = score >= 85 ? 'Good Security Posture' : score >= 70 ? 'Moderate — Some Issues' : 'Poor — Needs Attention';

  // Technologies
  const techTags = tech.slice(0, 10).map(t => `<span class="tag">${t.app || t.name}</span>`).join('')
    || '<span style="color:var(--muted);font-size:13px">No data</span>';

  box.innerHTML = `
    <div class="section-title">Security Score</div>
    <div class="score-section">
      <div class="score-circle">
        <div class="score-num card-value ${gradeColor}">${grade}</div>
        <div class="score-label">${score}/100</div>
      </div>
      <div class="score-text">
        <h3>${scoreText}</h3>
        <p>${pass} of ${total} checks passed &nbsp;·&nbsp; ${checks.filter(c=>c.status==='fail').length} issues found</p>
      </div>
    </div>

    <div class="section-title">Site Overview</div>
    <div class="cards-grid">
      <div class="info-card">
        <div class="card-header"><span class="card-icon">🌐</span><span class="card-label">Hostname</span></div>
        <div class="card-value">${hostname}</div>
      </div>
      <div class="info-card">
        <div class="card-header"><span class="card-icon">🔒</span><span class="card-label">Protocol</span></div>
        <div class="card-value ${isHTTPS ? 'good' : 'bad'}">${isHTTPS ? 'HTTPS (Secure)' : 'HTTP (Insecure)'}</div>
      </div>
      <div class="info-card">
        <div class="card-header"><span class="card-icon">📡</span><span class="card-label">IP Address</span></div>
        <div class="card-value">${ips.length ? ips[0] : 'Not resolved'}</div>
      </div>
      <div class="info-card">
        <div class="card-header"><span class="card-icon">🌍</span><span class="card-label">Country</span></div>
        <div class="card-value">${country}</div>
      </div>
      <div class="info-card">
        <div class="card-header"><span class="card-icon">🖥</span><span class="card-label">Server</span></div>
        <div class="card-value">${server}</div>
      </div>
      <div class="info-card">
        <div class="card-header"><span class="card-icon">📶</span><span class="card-label">HTTP Status</span></div>
        <div class="card-value ${httpStatus===200?'good':httpStatus>='400'?'bad':'warn'}">${httpStatus}</div>
      </div>
    </div>

    <div class="section-title">Technologies Detected</div>
    <div class="info-card" style="margin-bottom:28px;padding:16px 18px;">
      ${techTags}
    </div>

    <div class="section-title">Security Checks (${checks.length} total)</div>
    <div class="checks-list">
      ${checks.map(c => `
        <div class="check-item">
          <div class="check-badge ${c.status}">${c.status==='pass'?'✓':c.status==='fail'?'✕':c.status==='warn'?'!':'i'}</div>
          <div>
            <div class="check-name">${c.name}</div>
            <div class="check-desc">${c.desc}</div>
          </div>
        </div>
      `).join('')}
    </div>

    <div class="disclaimer" style="margin-top:8px;">
      <strong>⚠️ Disclaimer:</strong> Results are based on passive analysis using public APIs
      (urlscan.io, Google DNS, crt.sh). This tool does not perform active intrusion testing.
      Scanned via urlscan.io — results are publicly visible. Use responsibly.
    </div>
  `;

  box.style.display = 'block';
  box.scrollIntoView({ behavior: 'smooth', block: 'start' });
}