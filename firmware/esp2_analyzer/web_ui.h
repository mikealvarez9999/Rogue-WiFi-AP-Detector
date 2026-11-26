#pragma once
#include <Arduino.h>

const char WEB_DASHBOARD_HTML[] PROGMEM = R"rawliteral(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>RogueAP Monitor</title>
<style>
  :root{--bg:#0b111a;--card:#121b28;--bd:#1f2d42;--txt:#e6edf5;--mut:#8b9bb4;--ok:#22c55e;--warn:#f59e0b;--bad:#ef4444;--acc:#38bdf8}
  *{box-sizing:border-box;margin:0;padding:0}
  body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--txt);padding:14px;line-height:1.4}
  .wrap{max-width:1050px;margin:0 auto}
  header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:10px;margin-bottom:14px;padding-bottom:12px;border-bottom:1px solid var(--bd)}
  h1{font-size:1.25rem;font-weight:700;display:flex;align-items:center;gap:8px}
  .badge{display:inline-block;padding:3px 10px;border-radius:999px;font-size:.75rem;font-weight:700;letter-spacing:.4px}
  .b-clean{background:rgba(34,197,94,.16);color:var(--ok);border:1px solid rgba(34,197,94,.4)}
  .b-learn{background:rgba(245,158,11,.16);color:var(--warn);border:1px solid rgba(245,158,11,.4)}
  .b-threat{background:rgba(239,68,68,.2);color:var(--bad);border:1px solid rgba(239,68,68,.5);animation:pulse 1.2s infinite}
  @keyframes pulse{0%,100%{opacity:1}50%{opacity:.55}}
  .btns{display:flex;gap:8px;flex-wrap:wrap}
  button{background:#1d2b3f;color:var(--txt);border:1px solid var(--bd);padding:7px 13px;border-radius:7px;font-size:.82rem;font-weight:600;cursor:pointer}
  button:hover{background:#273954;border-color:var(--acc)}
  button.primary{background:#0284c7;border-color:#0ea5e9;color:#fff}
  button.primary:hover{background:#0369a1}
  button.sm{padding:4px 9px;font-size:.75rem}
  .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin-bottom:14px}
  .card{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:12px}
  .k{font-size:.72rem;color:var(--mut);text-transform:uppercase;letter-spacing:.5px}
  .v{font-size:1.35rem;font-weight:700;margin-top:3px}
  .sub{font-size:.75rem;color:var(--mut);margin-top:2px}
  h2{font-size:.95rem;margin-bottom:8px;color:#cbd5e1;display:flex;justify-content:space-between;align-items:center}
  .sec{margin-bottom:14px}
  table{width:100%;border-collapse:collapse;font-size:.82rem}
  th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--bd)}
  th{color:var(--mut);font-weight:600;font-size:.74rem;text-transform:uppercase}
  .tbl-wrap{overflow-x:auto}
  .mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.78rem}
  .st-Trusted{color:var(--ok);font-weight:600}
  .st-Unknown{color:var(--warn);font-weight:600}
  .st-Rogue{color:var(--bad);font-weight:700}
  .alert-box{background:rgba(239,68,68,.12);border:1px solid rgba(239,68,68,.45);border-radius:9px;padding:10px 12px;margin-bottom:8px}
  .alert-title{color:#fca5a5;font-weight:700;font-size:.9rem}
  .empty{color:var(--mut);font-size:.82rem;padding:8px 0}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>RogueAP Monitor <span id="sysBadge" class="badge b-learn">CONNECTING</span></h1>
      <div class="sub" id="sysSub">Waiting for telemetry...</div>
    </div>
    <div class="btns">
      <button class="primary" onclick="relearn()">Re-Learn Baseline (30s)</button>
    </div>
  </header>

  <div class="grid">
    <div class="card"><div class="k">Baseline</div><div class="v" id="vBase">-</div><div class="sub" id="vLearn">-</div></div>
    <div class="card"><div class="k">Visible APs</div><div class="v" id="vAps">0</div><div class="sub" id="vTrust">0 trusted</div></div>
    <div class="card"><div class="k">Deauth Rate</div><div class="v" id="vDeauth">0/s</div><div class="sub" id="vDeauthTot">0 total</div></div>
    <div class="card"><div class="k">UART Link</div><div class="v" id="vUart">-</div><div class="sub" id="vCh">CH -</div></div>
  </div>

  <div class="card sec">
    <h2>Active Threat Alerts</h2>
    <div id="threatsBox"><div class="empty">No active threats detected.</div></div>
  </div>

  <div class="card sec">
    <h2>Detected Access Points</h2>
    <div class="tbl-wrap">
      <table>
        <thead><tr><th>SSID</th><th>BSSID</th><th>CH</th><th>RSSI</th><th>Security</th><th>Status</th><th>Action</th></tr></thead>
        <tbody id="apsBody"><tr><td colspan="7" class="empty">Scanning...</td></tr></tbody>
      </table>
    </div>
  </div>

  <div class="card sec">
    <h2>Threat History Log</h2>
    <div class="tbl-wrap">
      <table>
        <thead><tr><th>Time</th><th>Type</th><th>SSID</th><th>BSSID</th><th>CH</th><th>RSSI</th><th>Details</th></tr></thead>
        <tbody id="histBody"><tr><td colspan="7" class="empty">No events recorded.</td></tr></tbody>
      </table>
    </div>
  </div>
</div>

<script>
function esc(s){return String(s||'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
async function relearn(){
  await fetch('/api/relearn',{method:'POST'});
  poll();
}
async function trustAp(bssid){
  const fd=new URLSearchParams();
  fd.append('bssid',bssid);
  await fetch('/api/trust',{method:'POST',body:fd});
  poll();
}
async function poll(){
  try{
    const r=await fetch('/api/status');
    const d=await r.json();
    const b=document.getElementById('sysBadge');
    b.textContent=d.status;
    b.className='badge '+(d.status==='THREAT'?'b-threat':(d.status==='LEARNING'?'b-learn':'b-clean'));
    document.getElementById('sysSub').textContent=
      `Uptime: ${d.uptime_s}s | Free Heap: ${Math.round(d.heap_free/1024)} KB | RX: ${d.uart_rx_frames} (Err: ${d.uart_err_frames})`;
    document.getElementById('vBase').textContent=d.baseline_count+' APs';
    document.getElementById('vLearn').textContent=d.learning?`Scanning: ${d.learn_remaining_s}s left`:'Monitoring active';
    const trustedCnt=(d.aps||[]).filter(a=>a.status==='Trusted').length;
    document.getElementById('vAps').textContent=(d.aps||[]).length;
    document.getElementById('vTrust').textContent=trustedCnt+' trusted visible';
    document.getElementById('vDeauth').textContent=d.deauth_rate+'/s';
    document.getElementById('vDeauthTot').textContent=d.total_deauths+' total';
    document.getElementById('vUart').textContent=d.uart_ok?'OK':'LINK LOST';
    document.getElementById('vCh').textContent='Sniffer CH '+d.sniffer_ch;

    const tb=document.getElementById('threatsBox');
    if(!d.threats||d.threats.length===0){
      tb.innerHTML='<div class="empty">No active threats detected.</div>';
    }else{
      tb.innerHTML=d.threats.map(t=>`<div class="alert-box">
        <div class="alert-title">${esc(t.type)} - ${esc(t.ssid||'<HIDDEN>')} (${esc(t.bssid)})</div>
        <div class="sub">CH ${t.ch} | RSSI ${t.rssi} dBm | ${esc(t.detail)}</div>
      </div>`).join('');
    }

    const ab=document.getElementById('apsBody');
    const aps=(d.aps||[]).slice().sort((a,b)=>b.rssi-a.rssi);
    if(aps.length===0){
      ab.innerHTML='<tr><td colspan="7" class="empty">No APs observed yet.</td></tr>';
    }else{
      ab.innerHTML=aps.map(a=>`<tr>
        <td>${a.hidden?'<i>&lt;HIDDEN&gt;</i>':esc(a.ssid)}</td>
        <td class="mono">${esc(a.bssid)}</td>
        <td>${a.ch}</td>
        <td>${a.rssi} dBm</td>
        <td>${esc(a.sec)}</td>
        <td class="st-${esc(a.status)}">${esc(a.status)}</td>
        <td>${a.status!=='Trusted'?`<button class="sm" onclick="trustAp('${esc(a.bssid)}')">Trust AP</button>`:'-'}</td>
      </tr>`).join('');
    }

    const hb=document.getElementById('histBody');
    const hist=(d.history||[]).slice().reverse();
    if(hist.length===0){
      hb.innerHTML='<tr><td colspan="7" class="empty">No events recorded.</td></tr>';
    }else{
      hb.innerHTML=hist.map(h=>`<tr>
        <td>${h.time_s}s</td>
        <td class="st-Rogue">${esc(h.type)}</td>
        <td>${esc(h.ssid||'<HIDDEN>')}</td>
        <td class="mono">${esc(h.bssid)}</td>
        <td>${h.ch}</td>
        <td>${h.rssi} dBm</td>
        <td>${esc(h.detail)}</td>
      </tr>`).join('');
    }
  }catch(e){
    document.getElementById('sysBadge').textContent='OFFLINE';
  }
}
poll();
setInterval(poll,800);
</script>
</body>
</html>)rawliteral";
