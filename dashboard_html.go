package main

const dashboardHTML =
	"<!DOCTYPE html>\n" +
	"<html lang=\"en\">\n" +
	"<head>\n" +
	"<meta charset=\"UTF-8\">\n" +
	"<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n" +
	"<title>AirBridge Control Panel</title>\n" +
	"<style>\n" +
	"  :root { --bg:#0f172a; --card:#1e293b; --border:#334155; --text:#f8fafc; --muted:#94a3b8; --accent:#38bdf8; --ok:#22c55e; --warn:#f59e0b; }\n" +
	"  * { box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, \"Segoe UI\", Roboto, sans-serif; }\n" +
	"  body { margin:0; background:var(--bg); color:var(--text); padding:24px; }\n" +
	"  .wrap { max-width:920px; margin:0 auto; }\n" +
	"  .header { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-bottom:20px; }\n" +
	"  h1 { margin:0; font-size:24px; display:flex; align-items:center; gap:10px; }\n" +
	"  .badge { font-size:12px; padding:4px 10px; border-radius:999px; background:#0284c7; color:white; }\n" +
	"  .status-bar { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:18px 20px; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:14px; margin-bottom:20px; }\n" +
	"  .dot { width:11px; height:11px; border-radius:50%; display:inline-block; margin-right:8px; background:var(--ok); }\n" +
	"  .dot.offline { background:var(--warn); }\n" +
	"  button { background:var(--accent); color:#0f172a; border:none; padding:9px 16px; border-radius:8px; font-weight:600; cursor:pointer; font-size:13px; }\n" +
	"  button:hover { opacity:0.92; }\n" +
	"  button.secondary { background:#334155; color:var(--text); }\n" +
	"  button.warn { background:var(--warn); color:#0f172a; }\n" +
	"  button.ok { background:var(--ok); color:#0f172a; }\n" +
	"  .card { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:20px; margin-bottom:20px; }\n" +
	"  .card h2 { margin:0 0 14px 0; font-size:17px; display:flex; justify-content:space-between; align-items:center; }\n" +
	"  table { width:100%; border-collapse:collapse; }\n" +
	"  th, td { text-align:left; padding:10px 8px; border-bottom:1px solid var(--border); font-size:14px; }\n" +
	"  th { color:var(--muted); font-weight:600; }\n" +
	"  input[type=\"text\"], input[type=\"number\"] { background:#0f172a; border:1px solid var(--border); color:var(--text); padding:8px 10px; border-radius:6px; width:100%; font-size:13px; }\n" +
	"  .grid2 { display:grid; grid-template-columns: 1fr 1fr; gap:16px; }\n" +
	"  @media (max-width: 700px) { .grid2 { grid-template-columns: 1fr; } }\n" +
	"  .sec-box { background:#0f172a; border:1px solid var(--border); border-radius:8px; padding:14px; }\n" +
	"  .sec-box label { display:flex; align-items:center; gap:8px; font-weight:600; font-size:14px; margin-bottom:8px; cursor:pointer; }\n" +
	"  .logs { background:#020617; border:1px solid var(--border); border-radius:8px; padding:12px; font-family:Consolas, monospace; font-size:12px; color:#cbd5e1; max-height:170px; overflow-y:auto; white-space:pre-wrap; }\n" +
	"  .tip { font-size:12.5px; color:var(--muted); margin-top:6px; line-height:1.45; }\n" +
	"</style>\n" +
	"</head>\n" +
	"<body>\n" +
	"<div class=\"wrap\">\n" +
	"  <div class=\"header\">\n" +
	"    <h1>AirBridge <span class=\"badge\">v1.1.0 Secure</span></h1>\n" +
	"    <div style=\"display:flex; gap:8px; flex-wrap:wrap;\">\n" +
	"      <button id=\"pauseBtn\" class=\"warn\" onclick=\"togglePause()\">Pause AirPrint</button>\n" +
	"      <button class=\"secondary\" onclick=\"refreshBroadcast()\">Refresh Wi-Fi</button>\n" +
	"      <button onclick=\"saveAll()\">Save Settings</button>\n" +
	"    </div>\n" +
	"  </div>\n" +
	"\n" +
	"  <div class=\"status-bar\">\n" +
	"    <div>\n" +
	"      <span id=\"netDot\" class=\"dot\"></span>\n" +
	"      <strong id=\"netStatus\">Checking Wi-Fi...</strong>\n" +
	"      <div class=\"tip\" id=\"lastSync\">Auto-heals every 5 seconds when Wi-Fi reconnects.</div>\n" +
	"    </div>\n" +
	"    <div id=\"trustActionBox\" style=\"display:none;\">\n" +
	"      <button class=\"ok\" onclick=\"trustCurrentWiFi()\">+ Trust This Wi-Fi</button>\n" +
	"    </div>\n" +
	"  </div>\n" +
	"\n" +
	"  <div class=\"card\">\n" +
	"    <h2>1. Shared Printers (Shown on Your iPhone)</h2>\n" +
	"    <table>\n" +
	"      <thead>\n" +
	"        <tr>\n" +
	"          <th style=\"width:70px;\">Share</th>\n" +
	"          <th>Windows Printer</th>\n" +
	"          <th>Name Shown on iPhone</th>\n" +
	"        </tr>\n" +
	"      </thead>\n" +
	"      <tbody id=\"printerRows\"></tbody>\n" +
	"    </table>\n" +
	"    <div class=\"tip\">Tick the printer(s) you want on your iPhone, then click <strong>Save Settings</strong>.</div>\n" +
	"  </div>\n" +
	"\n" +
	"  <div class=\"card\">\n" +
	"    <h2>2. Wi-Fi &amp; Privacy Protection</h2>\n" +
	"    <div class=\"grid2\">\n" +
	"      <div class=\"sec-box\">\n" +
	"        <label>\n" +
	"          <input type=\"checkbox\" id=\"wifiLockChk\">\n" +
	"          Approved Wi-Fi Lock (Recommended)\n" +
	"        </label>\n" +
	"        <input type=\"text\" id=\"allowedSSIDsInput\" placeholder=\"e.g. Home_WiFi, Office_5G\">\n" +
	"        <div class=\"tip\">Comma-separated Wi-Fi names. AirBridge automatically goes silent on cafes, hotels, or unknown Wi-Fi networks.</div>\n" +
	"      </div>\n" +
	"\n" +
	"      <div class=\"sec-box\">\n" +
	"        <label>Optional: Restrict to Specific iPhone IP(s)</label>\n" +
	"        <input type=\"text\" id=\"allowedIPsInput\" placeholder=\"Leave blank for any device on your Wi-Fi\">\n" +
	"        <div class=\"tip\">Optional comma-separated local IPs (e.g. <code>192.168.1.45</code>) so only your iPhone can print.</div>\n" +
	"      </div>\n" +
	"    </div>\n" +
	"    <div style=\"margin-top:12px; display:flex; align-items:center; gap:10px;\">\n" +
	"      <span style=\"font-size:13px; color:var(--muted);\">Max Print File Size (MB):</span>\n" +
	"      <input type=\"number\" id=\"maxJobMBInput\" min=\"5\" max=\"250\" value=\"50\" style=\"width:90px;\">\n" +
	"      <span class=\"tip\" style=\"margin:0;\">Blocks oversized files from flooding your printer queue.</span>\n" +
	"    </div>\n" +
	"  </div>\n" +
	"\n" +
	"  <div class=\"card\">\n" +
	"    <h2>3. Recent iPhone Print Jobs</h2>\n" +
	"    <table>\n" +
	"      <thead>\n" +
	"        <tr><th>#</th><th>Time</th><th>iPhone IP</th><th>Printer</th><th>Format</th><th>Pages</th><th>Status</th></tr>\n" +
	"      </thead>\n" +
	"      <tbody id=\"jobRows\"><tr><td colspan=\"7\" style=\"color:var(--muted);\">No print jobs received yet.</td></tr></tbody>\n" +
	"    </table>\n" +
	"  </div>\n" +
	"\n" +
	"  <div class=\"card\">\n" +
	"    <h2>Live Security &amp; Network Log</h2>\n" +
	"    <div class=\"logs\" id=\"logBox\">Loading...</div>\n" +
	"  </div>\n" +
	"</div>\n" +
	"\n" +
	"<script>\n" +
	"let currentPrinters = [];\n" +
	"let currentSecurity = {};\n" +
	"let formInitialized = false;\n" +
	"\n" +
	"async function loadStatus() {\n" +
	"  const res = await fetch('/api/status');\n" +
	"  const data = await res.json();\n" +
	"\n" +
	"  const dot = document.getElementById('netDot');\n" +
	"  const st = document.getElementById('netStatus');\n" +
	"  const pauseBtn = document.getElementById('pauseBtn');\n" +
	"  const trustBox = document.getElementById('trustActionBox');\n" +
	"\n" +
	"  currentSecurity = data.security || {};\n" +
	"  if (currentSecurity.paused) {\n" +
	"    pauseBtn.textContent = 'Resume AirPrint';\n" +
	"    pauseBtn.className = 'ok';\n" +
	"  } else {\n" +
	"    pauseBtn.textContent = 'Pause AirPrint';\n" +
	"    pauseBtn.className = 'warn';\n" +
	"  }\n" +
	"\n" +
	"  if (data.broadcasting) {\n" +
	"    dot.className = 'dot';\n" +
	"    st.textContent = 'Active & Broadcasting on Wi-Fi \"' + (data.current_ssid || 'Private Network') + '\" (' + (data.active_ips || []).join(', ') + ')';\n" +
	"    trustBox.style.display = 'none';\n" +
	"  } else {\n" +
	"    dot.className = 'dot offline';\n" +
	"    st.textContent = data.block_reason || 'AirPrint Silent';\n" +
	"    if (!currentSecurity.paused && currentSecurity.wifi_lock_enabled && data.current_ssid) {\n" +
	"      trustBox.style.display = 'block';\n" +
	"    } else {\n" +
	"      trustBox.style.display = 'none';\n" +
	"    }\n" +
	"  }\n" +
	"\n" +
	"  document.getElementById('lastSync').textContent = 'PC Host: ' + data.host + '.local | Auto-check heartbeat: ' + (data.last_refresh || 'now');\n" +
	"\n" +
	"  const isEditing = ['INPUT', 'TEXTAREA'].includes(document.activeElement.tagName);\n" +
	"  if (!isEditing || !formInitialized) {\n" +
	"    currentPrinters = data.printers || [];\n" +
	"    const tbody = document.getElementById('printerRows');\n" +
	"    tbody.innerHTML = '';\n" +
	"    currentPrinters.forEach((p, idx) => {\n" +
	"      const tr = document.createElement('tr');\n" +
	"      tr.innerHTML = `\n" +
	"        <td><input type=\"checkbox\" ${p.enabled ? 'checked' : ''} onchange=\"currentPrinters[${idx}].enabled = this.checked\"></td>\n" +
	"        <td>${p.windows_name}</td>\n" +
	"        <td><input type=\"text\" value=\"${p.air_name}\" oninput=\"currentPrinters[${idx}].air_name = this.value\"></td>\n" +
	"      `;\n" +
	"      tbody.appendChild(tr);\n" +
	"    });\n" +
	"\n" +
	"    document.getElementById('wifiLockChk').checked = !!currentSecurity.wifi_lock_enabled;\n" +
	"    document.getElementById('allowedSSIDsInput').value = (currentSecurity.allowed_ssids || []).join(', ');\n" +
	"    document.getElementById('allowedIPsInput').value = (currentSecurity.allowed_ips || []).join(', ');\n" +
	"    document.getElementById('maxJobMBInput').value = currentSecurity.max_job_mb || 50;\n" +
	"    formInitialized = true;\n" +
	"  }\n" +
	"\n" +
	"  const jobBody = document.getElementById('jobRows');\n" +
	"  if (data.jobs && data.jobs.length > 0) {\n" +
	"    jobBody.innerHTML = data.jobs.map(j => `\n" +
	"      <tr>\n" +
	"        <td>${j.id}</td><td>${j.time}</td><td>${j.client_ip}</td><td>${j.printer}</td><td>${j.format}</td><td>${j.pages}</td><td><strong>${j.status}</strong></td>\n" +
	"      </tr>\n" +
	"    `).join('');\n" +
	"  }\n" +
	"\n" +
	"  const logBox = document.getElementById('logBox');\n" +
	"  logBox.textContent = (data.logs || []).join('\\\\n');\n" +
	"  logBox.scrollTop = logBox.scrollHeight;\n" +
	"}\n" +
	"\n" +
	"async function saveAll() {\n" +
	"  const ssids = document.getElementById('allowedSSIDsInput').value\n" +
	"    .split(',').map(s => s.trim()).filter(Boolean);\n" +
	"  const ips = document.getElementById('allowedIPsInput').value\n" +
	"    .split(',').map(s => s.trim()).filter(Boolean);\n" +
	"  const maxMB = parseInt(document.getElementById('maxJobMBInput').value, 10) || 50;\n" +
	"\n" +
	"  const payload = {\n" +
	"    printers: currentPrinters,\n" +
	"    security: {\n" +
	"      paused: !!currentSecurity.paused,\n" +
	"      wifi_lock_enabled: document.getElementById('wifiLockChk').checked,\n" +
	"      allowed_ssids: ssids,\n" +
	"      allowed_ips: ips,\n" +
	"      max_job_mb: maxMB\n" +
	"    }\n" +
	"  };\n" +
	"\n" +
	"  await fetch('/api/save', {\n" +
	"    method: 'POST',\n" +
	"    headers: { 'Content-Type': 'application/json' },\n" +
	"    body: JSON.stringify(payload)\n" +
	"  });\n" +
	"  formInitialized = false;\n" +
	"  alert('Settings saved!');\n" +
	"  loadStatus();\n" +
	"}\n" +
	"\n" +
	"async function togglePause() {\n" +
	"  await fetch('/api/toggle-pause', { method: 'POST' });\n" +
	"  formInitialized = false;\n" +
	"  loadStatus();\n" +
	"}\n" +
	"\n" +
	"async function trustCurrentWiFi() {\n" +
	"  await fetch('/api/trust-current-wifi', { method: 'POST' });\n" +
	"  formInitialized = false;\n" +
	"  loadStatus();\n" +
	"}\n" +
	"\n" +
	"async function refreshBroadcast() {\n" +
	"  await fetch('/api/refresh', { method: 'POST' });\n" +
	"  formInitialized = false;\n" +
	"  loadStatus();\n" +
	"}\n" +
	"\n" +
	"loadStatus();\n" +
	"setInterval(loadStatus, 4000);\n" +
	"</script>\n" +
	"</body>\n" +
	"</html>"
