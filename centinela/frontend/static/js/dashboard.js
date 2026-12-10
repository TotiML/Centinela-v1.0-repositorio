/* ============================================================
   Centinela — dashboard.js
   Controla la simulación vía API REST y renderiza los datos
   en tiempo real (polling cada 1.2s).
   ============================================================ */

const els = {
  pulseDot: document.getElementById('pulseDot'),
  btnPostest: document.getElementById('btnPostest'),
  btnPretest: document.getElementById('btnPretest'),
  btnToggleRun: document.getElementById('btnToggleRun'),
  btnConfig: document.getElementById('btnConfig'),
  configPanel: document.getElementById('configPanel'),
  rangeSpeed: document.getElementById('rangeSpeed'),
  speedValue: document.getElementById('speedValue'),
  rangeEvents: document.getElementById('rangeEvents'),
  eventsValue: document.getElementById('eventsValue'),
  rangeAttack: document.getElementById('rangeAttack'),
  attackValue: document.getElementById('attackValue'),
  btnResetDb: document.getElementById('btnResetDb'),
  feedList: document.getElementById('feedList'),
  feedFaseBadge: document.getElementById('feedFaseBadge'),
  kpiPaquetes: document.getElementById('kpiPaquetes'),
  kpiAnomalos: document.getElementById('kpiAnomalos'),
  kpiAlertas: document.getElementById('kpiAlertas'),
  kpiFalsos: document.getElementById('kpiFalsos'),
  kpiTiempoDeteccion: document.getElementById('kpiTiempoDeteccion'),
  kpiTiempoAtencion: document.getElementById('kpiTiempoAtencion'),
  kpiOportunidad: document.getElementById('kpiOportunidad'),
  kpiInterrumpidas: document.getElementById('kpiInterrumpidas'),
  compareStats: document.getElementById('compareStats'),
  tablaBody: document.querySelector('#tablaIncidentes tbody'),
};

let state = { running: false, fase: 'postest' };
let chartTiempos, chartComparativo;

/* ---------------- CONTROLES ---------------- */

els.btnToggleRun.addEventListener('click', async () => {
  if (state.running) {
    await api('/api/pause', 'POST');
  } else {
    await api('/api/start', 'POST', { fase: state.fase });
  }
  refreshStatus();
});

[els.btnPostest, els.btnPretest].forEach(btn => {
  btn.addEventListener('click', async () => {
    const fase = btn.dataset.fase;
    state.fase = fase;
    document.querySelectorAll('.phase-btn').forEach(b => b.classList.remove('active', 'pre'));
    btn.classList.add('active');
    if (fase === 'pretest') btn.classList.add('pre');
    await api('/api/set_fase', 'POST', { fase });
    els.feedFaseBadge.textContent = fase.toUpperCase();
    els.feedFaseBadge.className = 'badge' + (fase === 'pretest' ? ' pre' : '');
    loadTable();
  });
});

els.btnConfig.addEventListener('click', () => {
  els.configPanel.classList.toggle('open');
});

els.rangeSpeed.addEventListener('input', () => {
  els.speedValue.textContent = parseFloat(els.rangeSpeed.value).toFixed(1) + 'x';
  api('/api/config', 'POST', { speed: parseFloat(els.rangeSpeed.value) });
});
els.rangeEvents.addEventListener('input', () => {
  els.eventsValue.textContent = els.rangeEvents.value;
  api('/api/config', 'POST', { events_per_tick: parseInt(els.rangeEvents.value) });
});
els.rangeAttack.addEventListener('input', () => {
  els.attackValue.textContent = els.rangeAttack.value + '%';
  api('/api/config', 'POST', { attack_ratio: parseInt(els.rangeAttack.value) / 100 });
});
els.btnResetDb.addEventListener('click', async () => {
  if (!confirm('Esto borrará todos los eventos, alertas e incidentes registrados. ¿Continuar?')) return;
  await api('/api/reset_db', 'POST');
  location.reload();
});

/* ---------------- API HELPER ---------------- */

async function api(url, method = 'GET', body) {
  const opts = { method, headers: { 'Content-Type': 'application/json' } };
  if (body) opts.body = JSON.stringify(body);
  const res = await fetch(url, opts);
  if (res.status === 401) { location = '/login'; return {}; }
  return res.json();
}

/* ---------------- ESTADO / POLLING ---------------- */

function updateRunButton() {
  els.btnToggleRun.textContent = state.running ? 'Pausar simulación' : 'Iniciar simulación';
  els.btnToggleRun.classList.toggle('running', state.running);
  els.pulseDot.classList.toggle('live', state.running);
}

function fmtMin(v) {
  return (v || 0).toFixed(1);
}

async function refreshStatus() {
  const data = await api('/api/status');
  state.running = data.state.running;
  state.fase = data.state.fase;
  updateRunButton();

  if (data.metrics) {
    const m = data.metrics;
    els.kpiPaquetes.textContent = m.paquetes_analizados.toLocaleString('es-PE');
    els.kpiAnomalos.textContent = m.patrones_anomalos_detectados;
    els.kpiAlertas.textContent = m.alertas_generadas;
    els.kpiFalsos.textContent = m.falsos_positivos;
    els.kpiTiempoDeteccion.innerHTML = fmtMin(m.tiempo_deteccion_prom_min) + '<small>min</small>';
    els.kpiTiempoAtencion.innerHTML = fmtMin(m.tiempo_atencion_prom_min) + '<small>min</small>';
    els.kpiOportunidad.innerHTML = m.pct_oportunidad + '<small>%</small>';
    els.kpiInterrumpidas.textContent = m.operaciones_interrumpidas;
  }

  renderFeed(data.log || []);
}

function renderFeed(log) {
  if (!log.length) return;
  els.feedList.innerHTML = log.map(item => {
    let cls = item.es_ataque ? 'ataque' : '';
    let tag = '';
    if (item.alerta) {
      cls = item.falso_positivo ? 'fp' : `alerta-${item.severidad}`;
      tag = `<span class="feed-tag ${item.severidad}">${item.falso_positivo ? 'FALSO+' : item.alerta}</span>`;
    }
    const time = new Date(item.timestamp).toLocaleTimeString('es-PE', { hour12: false });
    return `
      <div class="feed-item ${cls}">
        <span class="feed-time">${time}</span>
        <span class="feed-desc">${labelTipo(item.tipo_evento)} <span class="ip">${item.ip_origen} · ${item.area_afectada}</span></span>
        ${tag}
      </div>`;
  }).join('');
}

function labelTipo(tipo) {
  const map = {
    benigno: 'Tráfico normal',
    port_scan: 'Escaneo de puertos',
    dos_flood: 'Inundación DoS',
    brute_force: 'Fuerza bruta',
    exfiltration: 'Posible exfiltración',
    malware_beacon: 'Beacon C2 sospechoso',
  };
  return map[tipo] || tipo;
}

/* ---------------- COMPARATIVO ---------------- */

async function refreshComparativo() {
  const data = await api('/api/comparativo');
  if (!data.pretest || !data.postest) return;

  const labels = ['Tiempo de detección (min)', 'Tiempo de atención (min)'];
  const pre = [data.pretest.tiempo_deteccion_prom_min, data.pretest.tiempo_atencion_prom_min];
  const post = [data.postest.tiempo_deteccion_prom_min, data.postest.tiempo_atencion_prom_min];

  if (!chartComparativo) {
    chartComparativo = new Chart(document.getElementById('chartComparativo'), {
      type: 'bar',
      data: {
        labels,
        datasets: [
          { label: 'Pretest', data: pre, backgroundColor: '#F0B429', borderRadius: 6 },
          { label: 'Postest', data: post, backgroundColor: '#35D0C0', borderRadius: 6 },
        ],
      },
      options: chartOptions('Minutos'),
    });
  } else {
    chartComparativo.data.datasets[0].data = pre;
    chartComparativo.data.datasets[1].data = post;
    chartComparativo.update('none');
  }

  els.compareStats.innerHTML = `
    <div class="compare-stat">
      <span class="label">Reducción tiempo de detección</span>
      <span class="value ${data.reduccion_tiempo_deteccion_pct < 0 ? 'neg' : ''}">${data.reduccion_tiempo_deteccion_pct}%</span>
    </div>
    <div class="compare-stat">
      <span class="label">Reducción tiempo de atención</span>
      <span class="value ${data.reduccion_tiempo_atencion_pct < 0 ? 'neg' : ''}">${data.reduccion_tiempo_atencion_pct}%</span>
    </div>
    <div class="compare-stat">
      <span class="label">Reducción tiempo total de respuesta</span>
      <span class="value ${data.reduccion_tiempo_total_pct < 0 ? 'neg' : ''}">${data.reduccion_tiempo_total_pct}%</span>
    </div>
  `;
}

function chartOptions(yLabel) {
  return {
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: { labels: { color: '#93A2C0', font: { family: 'Space Grotesk', size: 11 } } },
    },
    scales: {
      x: { ticks: { color: '#93A2C0', font: { size: 10.5 } }, grid: { color: '#1A2743' } },
      y: {
        ticks: { color: '#93A2C0' }, grid: { color: '#1A2743' },
        title: { display: !!yLabel, text: yLabel, color: '#5E6E8F' },
      },
    },
  };
}

/* ---------------- SERIE TEMPORAL (línea) ---------------- */

async function refreshSerie() {
  const data = await api(`/api/serie/${state.fase}`);
  const labels = data.map((d, i) => `#${i + 1}`);
  const det = data.map(d => d.tiempo_deteccion_min);
  const ate = data.map(d => d.tiempo_atencion_min);

  if (!chartTiempos) {
    chartTiempos = new Chart(document.getElementById('chartTiempos'), {
      type: 'line',
      data: {
        labels,
        datasets: [
          { label: 'Detección', data: det, borderColor: '#F0B429', backgroundColor: 'rgba(240,180,41,0.08)', tension: 0.3, fill: true, pointRadius: 0 },
          { label: 'Atención', data: ate, borderColor: '#F16565', backgroundColor: 'rgba(241,101,101,0.06)', tension: 0.3, fill: true, pointRadius: 0 },
        ],
      },
      options: { ...chartOptions('Minutos'), plugins: { legend: { display: false } } },
    });
  } else {
    chartTiempos.data.labels = labels;
    chartTiempos.data.datasets[0].data = det;
    chartTiempos.data.datasets[1].data = ate;
    chartTiempos.update('none');
  }
}

/* ---------------- TABLA DE INCIDENTES ---------------- */

async function loadTable() {
  const data = await api(`/api/incidentes?fase=${state.fase}`);
  els.tablaBody.innerHTML = data.map(r => `
    <tr>
      <td>${r.codigo}</td>
      <td>${labelTipo(r.tipo_evento)}</td>
      <td>${r.area_afectada}</td>
      <td>${(r.tiempo_deteccion_min || 0).toFixed(2)}</td>
      <td>${(r.tiempo_atencion_min || 0).toFixed(2)}</td>
      <td class="${r.identificado_oportunamente ? 'si' : 'no'}">${r.identificado_oportunamente ? 'Sí' : 'No'}</td>
      <td class="${r.operaciones_interrumpidas ? 'no' : 'si'}">${r.operaciones_interrumpidas ? 'Sí' : 'No'}</td>
    </tr>
  `).join('') || '<tr><td colspan="7" style="color:#5E6E8F;font-family:var(--font-display)">Sin incidentes registrados aún.</td></tr>';
}

/* ---------------- LOOP PRINCIPAL ---------------- */

async function tick() {
  await refreshStatus();
  await refreshSerie();
  await loadTable();
}

setInterval(tick, 1200);
setInterval(refreshComparativo, 3000);
tick();
refreshComparativo();

fetch('/api/me').then(r=>r.json()).then(m=>{document.getElementById('userChip').textContent=m.usuario+' · '+m.rol;if(m.rol!=='analista'){['btnToggleRun','btnConfig','btnPostest','btnPretest'].forEach(id=>{const e=document.getElementById(id);if(e){e.disabled=true;e.title='Solo el analista puede operar (RN-02)';}});}});
