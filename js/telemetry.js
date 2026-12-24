/* ═══════════════════════════════════════════════════════════════
   YA//OS 3.0 — Sentinel SOC Real Live Attack Telemetry Engine
   Zero fake traffic · 100% driven by server.mjs SSE stream
   Real Ping, Bots, Scanners, SQLi, XSS, Traversal, DoS & DDoS
   ═══════════════════════════════════════════════════════════════ */

import { TARGET_NODE } from './data.js';

// Simplified equirectangular continent polygons [lon, lat]
const LAND_POLYGONS = [
  [[-168,66],[-156,71],[-132,70],[-112,68],[-96,62],[-80,63],[-64,58],[-55,51],[-64,45],[-70,42],[-76,35],[-81,25],[-83,29],[-91,29],[-97,26],[-96,19],[-88,16],[-82,9],[-78,8],[-84,12],[-92,15],[-104,19],[-111,26],[-117,32],[-124,42],[-126,51],[-138,59],[-152,60],[-165,55]],
  [[-52,60],[-43,60],[-20,72],[-22,82],[-55,83],[-70,76],[-58,68]],
  [[-78,10],[-68,11],[-58,6],[-49,0],[-35,-6],[-38,-14],[-42,-23],[-48,-28],[-55,-35],[-64,-43],[-69,-55],[-74,-52],[-73,-36],[-71,-18],[-81,-5],[-78,4]],
  [[-9,37],[-9,43],[-1,44],[2,48],[-4,49],[2,51],[8,54],[10,58],[5,61],[14,68],[28,71],[38,67],[42,60],[36,52],[28,46],[26,41],[20,39],[14,41],[8,44],[2,42],[-5,36]],
  [[-6,50],[2,51],[1,55],[-3,59],[-6,57],[-5,53]],
  [[-17,15],[-12,28],[-5,35],[10,37],[16,32],[25,31],[33,31],[39,20],[43,12],[51,11],[44,2],[40,-10],[35,-24],[28,-33],[18,-34],[15,-22],[12,-6],[8,4],[0,5],[-10,6],[-16,12]],
  [[28,41],[36,36],[43,31],[48,30],[58,22],[52,15],[44,12],[36,28],[40,38],[48,42],[56,48],[42,60],[44,68],[72,72],[106,75],[140,72],[170,66],[164,58],[144,54],[138,44],[128,36],[122,39],[121,31],[118,22],[108,18],[105,10],[100,13],[103,2],[98,8],[92,22],[85,20],[77,8],[72,18],[67,25],[60,25],[50,30],[40,36]],
  [[130,31],[136,34],[141,38],[145,44],[140,42],[134,36]],
  [[96,5],[104,-5],[118,-8],[128,-5],[122,2],[112,2],[102,2]],
  [[114,-22],[122,-18],[132,-12],[142,-11],[148,-19],[153,-28],[149,-37],[140,-38],[129,-32],[115,-34],[113,-27]],
];

function pointInPoly(lon, lat, poly) {
  let inside = false;
  for (let i = 0, j = poly.length - 1; i < poly.length; j = i++) {
    const xi = poly[i][0];
    const yi = poly[i][1];
    const xj = poly[j][0];
    const yj = poly[j][1];
    const intersect = (yi > lat) !== (yj > lat) && lon < ((xj - xi) * (lat - yi)) / (yj - yi + 1e-9) + xi;
    if (intersect) inside = !inside;
  }
  return inside;
}

function projectLonLat(lon, lat, w, h) {
  return {
    x: ((lon + 180) / 360) * w,
    y: ((78 - lat) / (78 + 56)) * h,
  };
}

function fmtUptime(sec) {
  const s = Math.max(0, Math.floor(sec || 0));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const r = s % 60;
  if (h > 0) return `${h}h ${m}m ${r}s`;
  if (m > 0) return `${m}m ${r}s`;
  return `${r}s`;
}

export class TelemetryEngine {
  constructor({ container, scene3d, sound, toast, onStatusUpdate }) {
    this.container = container;
    this.scene3d = scene3d;
    this.sound = sound;
    this.toast = toast || (() => {});
    this.onStatusUpdate = onStatusUpdate || (() => {});

    this.online = false;
    this.storage = 'memory';
    this.transport = 'connecting'; // 'sse' | 'poll'
    this.visible = true;
    this.mode = 'ips';
    this.theme = 'obsidian';
    this.inspectorTab = 'summary'; // 'summary' | 'raw' | 'blocks'
    this._seenEventIds = new Set();
    this._activeOps = new Set();
    this.captures = [];
    this.captureFilter = 'all';
    this._capturesLoaded = false;
    this._pollTimer = null;
    this._sseFailCount = 0;
    this.stats = {
      uptimeSec: 0,
      activeConnections: 0,
      totalRequests: 0,
      totalAttacks: 0,
      totalBlocked: 0,
      reqPerSec: 0,
      blockedPerSec: 0,
      meanResponseMs: 0,
      surgeActive: false,
      breakdown: { ping: 0, bots: 0, probes: 0, dos: 0, ddos: 0 },
      activeBlocks: [],
    };
    this.events = [];
    this.selectedEventId = null;
    this.inboundSeries = new Array(60).fill(0);
    this.blockedSeries = new Array(60).fill(0);

    this.mapArcs = [];
    this.ripples = [];
    this.mapCache = document.createElement('canvas');
    this.mapWidth = 0;
    this.mapHeight = 0;
    this.sparkW = 0;
    this.sparkH = 0;
    this._lastArcCountText = '';
    this._lastFrameTime = performance.now();
    this._lastIdleDraw = 0;
    this._sse = null;
    this._reconnectTimer = null;

    this._renderDOM();
    this._bindEvents();
    this._renderFeed();
    this._renderInspector();
    this._resizeCanvases();

    this.ro = new ResizeObserver(() => this._resizeCanvases());
    this.ro.observe(this.mapFrame);
    this.ro.observe(this.sparkCanvas);

    this._fetchSnapshot();
    this._connectSSE();
    this._raf = requestAnimationFrame((t) => this._loop(t));
  }

  _renderDOM() {
    this.container.innerHTML = `
      <div class="soc-root">
        <div class="soc-toolbar">
          <span class="soc-sim-badge" id="socSensorBadge">
            <span class="soc-sim-dot"></span>
            <span id="socSensorText">CONNECTING SENSOR...</span>
          </span>
          <div class="soc-toolbar-right">
            <button type="button" class="soc-admin-btn" id="socAdminBtn" title="Unlock/lock admin controls (Ban, Mode, Clear)">🔒 Admin</button>
            <div class="segmented" role="group" aria-label="Defense mode">
              <span class="seg-slider" id="socModeSlider" aria-hidden="true"></span>
              <button type="button" class="seg-btn active" data-mode="ips">IPS AUTO</button>
              <button type="button" class="seg-btn" data-mode="ids">IDS MONITOR</button>
              <button type="button" class="seg-btn" data-mode="zerotrust">ZERO-TRUST</button>
            </div>
          </div>
        </div>

        <div class="soc-probe-bar">
          <span class="soc-probe-lbl">LIVE TEST:</span>
          <button type="button" class="probe-btn" data-probe="ping">Ping</button>
          <button type="button" class="probe-btn warn" data-probe="bot">Bot</button>
          <button type="button" class="probe-btn warn" data-probe="sqli">SQLi</button>
          <button type="button" class="probe-btn danger" data-probe="dos">DoS Burst</button>
          <span class="soc-activity-pill" id="socActivityPill" aria-live="polite" hidden><span class="soc-spinner"></span><span id="socActivityText"></span></span>
          <button type="button" class="probe-btn export" id="socExportJson" title="Download JSON Incident Report">JSON</button>
          <button type="button" class="probe-btn export" id="socExportCsv" title="Download CSV Incident Report">CSV</button>
          <button type="button" class="probe-btn muted" id="socClearBtn">Clear</button>
        </div>

        <div class="soc-map-frame">
          <canvas class="soc-map-canvas"></canvas>
          <span class="soc-map-hud hud-tl">TARGET: ${TARGET_NODE.id}</span>
          <span class="soc-map-hud hud-tr" id="socMapState">POSTURE: STANDBY</span>
          <span class="soc-map-hud hud-bl">24.86°N · 67.01°E · KARACHI</span>
          <span class="soc-map-hud hud-br tabular" id="socArcCount">ACTIVE VECTORS: 0</span>
        </div>

        <div class="soc-telemetry-row">
          <div class="soc-kpi-strip">
            <div class="soc-kpi">
              <div class="soc-kpi-lbl">BLOCKED / SEC</div>
              <div class="soc-kpi-val cyan tabular" id="socKpiBps">0</div>
            </div>
            <div class="soc-kpi">
              <div class="soc-kpi-lbl">PING · BOTS · PROBES</div>
              <div class="soc-kpi-val amber tabular" id="socKpiPbp">0 · 0 · 0</div>
            </div>
            <div class="soc-kpi">
              <div class="soc-kpi-lbl">DOS · DDOS</div>
              <div class="soc-kpi-val crimson tabular" id="socKpiDos">0 · 0</div>
            </div>
            <div class="soc-kpi">
              <div class="soc-kpi-lbl">ACTIVE TCP</div>
              <div class="soc-kpi-val emerald tabular" id="socKpiTcp">0</div>
            </div>
          </div>
          <div class="soc-spark-card">
            <div class="soc-spark-head">
              <span>REAL TRAFFIC (60S)</span>
              <span class="soc-spark-legend">
                <span><i class="leg-dot" style="background:var(--cyan)"></i>REQ</span>
                <span><i class="leg-dot" style="background:var(--crimson)"></i>BLOCK</span>
              </span>
            </div>
            <canvas class="soc-spark-canvas"></canvas>
          </div>
        </div>

        <div class="soc-lower-grid">
          <div class="soc-panel">
            <div class="soc-panel-head">
              <span>LIVE ATTACK STREAM</span>
              <span class="tabular" id="socTotalBlocked">0 BLOCKED</span>
            </div>
            <div class="soc-feed-list" id="socFeedList"></div>
          </div>

          <div class="soc-panel">
            <div class="soc-panel-head soc-panel-head-tabs">
              <div class="soc-ins-tabs" role="tablist" aria-label="Packet Inspector View">
                <button type="button" class="soc-ins-tab active" data-ins-tab="summary">SUMMARY</button>
                <button type="button" class="soc-ins-tab" data-ins-tab="raw">RAW FRAME</button>
                <button type="button" class="soc-ins-tab" data-ins-tab="blocks" id="socBlocksTabBtn">BLOCKLIST (0)</button>
                <button type="button" class="soc-ins-tab" data-ins-tab="captures" id="socCapturesTabBtn">TRAPPED 🔒</button>
              </div>
              <span class="soc-ins-tag tabular" id="socInsTag">STANDBY</span>
            </div>
            <div class="soc-inspector-body" id="socInspector"></div>
          </div>
        </div>
      </div>
    `;

    this.sensorBadge = this.container.querySelector('#socSensorBadge');
    this.sensorText = this.container.querySelector('#socSensorText');
    this.mapFrame = this.container.querySelector('.soc-map-frame');
    this.mapCanvas = this.container.querySelector('.soc-map-canvas');
    this.mapCtx = this.mapCanvas.getContext('2d');
    this.sparkCanvas = this.container.querySelector('.soc-spark-canvas');
    this.sparkCtx = this.sparkCanvas.getContext('2d');
    this.feedEl = this.container.querySelector('#socFeedList');
    this.inspectorEl = this.container.querySelector('#socInspector');
    this.mapStateEl = this.container.querySelector('#socMapState');
    this.arcCountEl = this.container.querySelector('#socArcCount');
    this.kpiBps = this.container.querySelector('#socKpiBps');
    this.kpiPbp = this.container.querySelector('#socKpiPbp');
    this.kpiDos = this.container.querySelector('#socKpiDos');
    this.kpiTcp = this.container.querySelector('#socKpiTcp');
    this.totalEl = this.container.querySelector('#socTotalBlocked');
    this.insTagEl = this.container.querySelector('#socInsTag');
    this.blocksTabBtn = this.container.querySelector('#socBlocksTabBtn');
    this.capturesTabBtn = this.container.querySelector('#socCapturesTabBtn');
    this.exportJsonBtn = this.container.querySelector('#socExportJson');
    this.exportCsvBtn = this.container.querySelector('#socExportCsv');
    this.clearBtn = this.container.querySelector('#socClearBtn');
    this.adminBtn = this.container.querySelector('#socAdminBtn');
    this.activityPill = this.container.querySelector('#socActivityPill');
    this.activityText = this.container.querySelector('#socActivityText');
    this.modeSlider = this.container.querySelector('#socModeSlider');
  }

  _bindEvents() {
    this.container.querySelectorAll('.seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => this.setDefenseMode(btn.dataset.mode));
    });

    this.container.querySelectorAll('[data-probe]').forEach((btn) => {
      btn.addEventListener('click', () => this.runLiveTest(btn.dataset.probe));
    });

    this.exportJsonBtn.addEventListener('click', () => this.exportReport('json'));
    this.exportCsvBtn.addEventListener('click', () => this.exportReport('csv'));
    this.clearBtn.addEventListener('click', () => this.clearLogs());

    if (this.adminBtn) {
      const syncAdminBtn = () => {
        const unlocked = Boolean(window.__yaAdmin?.authenticated);
        this.adminBtn.textContent = unlocked ? '🔓 Admin' : '🔒 Admin';
        this.adminBtn.classList.toggle('unlocked', unlocked);
        if (this.capturesTabBtn) {
          this.capturesTabBtn.textContent = unlocked ? `TRAPPED (${this.captures.length})` : 'TRAPPED 🔒';
        }
        if (!unlocked) {
          this.captures = [];
          this._capturesLoaded = false;
        }
        if (this.inspectorTab === 'captures') this._renderInspector();
      };
      syncAdminBtn();
      window.addEventListener('ya:admin-change', syncAdminBtn);
      window.addEventListener('ya:ctf-trapped', (e) => {
        if (e.detail) this._ingestRealEvent(e.detail);
        if (window.__yaAdmin?.authenticated && this.inspectorTab === 'captures') {
          this._loadCaptures(false);
        }
      });
      window.__yaAdmin?.check?.();
      this.adminBtn.addEventListener('click', async () => {
        this.sound.playClick();
        if (window.__yaAdmin?.authenticated) {
          await window.__yaAdmin.logout();
        } else {
          await window.__yaAdmin?.promptLogin('Unlock Sentinel SOC admin actions (Ban, Defense Mode, Clear).');
        }
      });
    }

    // Inspector tabs
    this.container.querySelectorAll('[data-ins-tab]').forEach((btn) => {
      btn.addEventListener('click', () => {
        this.inspectorTab = btn.dataset.insTab;
        this.container.querySelectorAll('[data-ins-tab]').forEach((b) => b.classList.toggle('active', b === btn));
        this.sound.playClick();
        if (this.inspectorTab === 'captures') {
          this._loadCaptures(true);
        }
        this._renderInspector();
        this.inspectorEl.classList.remove('ins-pane-enter');
        void this.inspectorEl.offsetWidth;
        this.inspectorEl.classList.add('ins-pane-enter');
      });
    });

    // Delegated Inspector actions (Ban/Unban/Copy Frame/Captures)
    this.inspectorEl.addEventListener('click', (e) => {
      const unlockCapBtn = e.target.closest('#socUnlockCapturesBtn');
      if (unlockCapBtn) {
        this._loadCaptures(true);
        return;
      }
      const refCapBtn = e.target.closest('#socRefreshCapturesBtn');
      if (refCapBtn) {
        this._loadCaptures(false);
        return;
      }
      const copyCapBtn = e.target.closest('[data-copy-ip]');
      if (copyCapBtn) {
        const ip = copyCapBtn.dataset.copyIp;
        if (ip && navigator.clipboard?.writeText) {
          navigator.clipboard.writeText(ip).then(() => {
            this.sound.playClick();
            this.toast(`Copied trapped IP ${ip}`);
          }).catch(() => {});
        }
        return;
      }
      const delCapBtn = e.target.closest('[data-del-cap]');
      if (delCapBtn) {
        this._deleteCapture(Number(delCapBtn.dataset.delCap), delCapBtn);
        return;
      }
      const capFilterBtn = e.target.closest('[data-cap-filter]');
      if (capFilterBtn) {
        this.captureFilter = capFilterBtn.dataset.capFilter || 'all';
        this.sound.playClick();
        this._renderInspector();
        return;
      }
      const banBtn = e.target.closest('[data-ban-ip]');
      if (banBtn) {
        this.banIp(banBtn.dataset.banIp, banBtn.dataset.banReason || 'Manual SOC Block', true, banBtn);
        return;
      }
      const unbanBtn = e.target.closest('[data-unban-ip]');
      if (unbanBtn) {
        this.unbanIp(unbanBtn.dataset.unbanIp, true, unbanBtn);
        return;
      }
      const copyFrameBtn = e.target.closest('#socCopyRawFrame');
      if (copyFrameBtn) {
        const frameEl = this.inspectorEl.querySelector('#socRawFramePre');
        if (frameEl && navigator.clipboard?.writeText) {
          navigator.clipboard.writeText(frameEl.textContent || '').then(() => {
            this.sound.playClick();
            this.toast('Copied raw HTTP frame');
          }).catch(() => {});
        }
      }
    });

    this.inspectorEl.addEventListener('submit', (e) => {
      if (e.target.id === 'socBanForm') {
        e.preventDefault();
        const input = this.inspectorEl.querySelector('#socBanIpInput');
        const reasonEl = this.inspectorEl.querySelector('#socBanReasonInput');
        const submitBtn = e.target.querySelector('button[type="submit"]');
        if (input && input.value.trim()) {
          this.banIp(input.value.trim(), reasonEl?.value.trim() || 'Manual SOC Block', true, submitBtn);
        }
      }
    });

    // Single delegated click handler (zero per-row listener churn)
    this.feedEl.addEventListener('click', (e) => {
      const row = e.target.closest('.soc-event-row');
      if (!row) return;
      const nextId = row.dataset.eventId;
      if (!nextId) return;
      const prev = this.feedEl.querySelector('.soc-event-row.selected');
      if (prev) prev.classList.remove('selected');
      row.classList.add('selected');
      this.selectedEventId = nextId;
      this.sound.playClick();
      this._renderInspector();
    });
  }

  _applySnapshot(data, { detectNew = false } = {}) {
    this.online = true;
    this.storage = data.storage || this.storage || 'memory';
    this.mode = data.mode || 'ips';
    this._syncModeButtons();
    this.stats = {
      uptimeSec: data.uptimeSec || 0,
      activeConnections: data.activeConnections || 0,
      totalRequests: data.totalRequests || 0,
      totalAttacks: data.totalAttacks || 0,
      totalBlocked: data.totalBlocked || 0,
      reqPerSec: data.reqPerSec || 0,
      blockedPerSec: data.blockedPerSec || 0,
      meanResponseMs: data.meanResponseMs || 0,
      surgeActive: Boolean(data.surgeActive),
      breakdown: data.breakdown || { ping: 0, bots: 0, probes: 0, dos: 0, ddos: 0 },
      activeBlocks: data.activeBlocks || [],
    };
    const nextEvents = Array.isArray(data.events) ? data.events : [];
    if (detectNew && this._seenEventIds.size > 0) {
      const fresh = nextEvents.filter((ev) => !this._seenEventIds.has(ev.id)).slice(0, 6);
      fresh.reverse().forEach((ev) => this._spawnVisualArc(ev));
    }
    this._seenEventIds = new Set(nextEvents.map((ev) => ev.id));
    this.events = nextEvents;
    if (!this.selectedEventId || !this.events.some((e) => e.id === this.selectedEventId)) {
      this.selectedEventId = this.events[0]?.id || null;
    }
    this.inboundSeries = Array.isArray(data.inboundSeries) ? data.inboundSeries : new Array(60).fill(0);
    this.blockedSeries = Array.isArray(data.blockedSeries) ? data.blockedSeries : new Array(60).fill(0);
    this._updateKPIs();
    this._renderFeed();
    this._renderInspector();
    this._drawSparkline();
    this._emitStatus();
  }

  async _fetchSnapshot(opts = {}) {
    try {
      const r = await fetch('/api/telemetry/stats', { cache: 'no-store' });
      if (!r.ok) return false;
      const data = await r.json();
      if (data && data.online) {
        this._applySnapshot(data, opts);
        return true;
      }
      return false;
    } catch {
      return false;
    }
  }

  _startPolling() {
    if (this._pollTimer) return;
    this.transport = 'poll';
    this._syncSensorBadge();
    this._pollTimer = setInterval(() => {
      if (document.hidden) return;
      this._fetchSnapshot({ detectNew: true });
    }, 2500);
  }

  _stopPolling() {
    if (this._pollTimer) {
      clearInterval(this._pollTimer);
      this._pollTimer = null;
    }
  }

  _scheduleReconnect() {
    if (this._reconnectTimer || this._pollTimer) return;
    this._reconnectTimer = setTimeout(() => {
      this._reconnectTimer = null;
      this._connectSSE();
    }, 1800);
  }

  _connectSSE() {
    if (typeof EventSource === 'undefined') {
      this._startPolling();
      return;
    }
    if (this._sse) {
      try { this._sse.close(); } catch {}
      this._sse = null;
    }
    try {
      const es = new EventSource('/api/telemetry/stream');
      this._sse = es;

      es.addEventListener('open', () => {
        this._sseFailCount = 0;
        this._stopPolling();
        this.online = true;
        this.transport = 'sse';
        this._syncSensorBadge();
      });

      es.addEventListener('snapshot', (e) => {
        this.transport = 'sse';
        this._applySnapshot(JSON.parse(e.data));
      });

      es.addEventListener('event', (e) => {
        const payload = JSON.parse(e.data);
        if (payload.stats) {
          if (payload.stats.storage) this.storage = payload.stats.storage;
          if (Array.isArray(payload.stats.inboundSeries)) this.inboundSeries = payload.stats.inboundSeries;
          if (Array.isArray(payload.stats.blockedSeries)) this.blockedSeries = payload.stats.blockedSeries;
          Object.assign(this.stats, payload.stats);
        }
        const ev = payload.event;
        if (ev) {
          this._seenEventIds.add(ev.id);
          this.events.unshift(ev);
          if (this.events.length > 40) this.events.pop();
          if (!this.selectedEventId) this.selectedEventId = ev.id;
          this._prependEventRow(ev);
          this._spawnVisualArc(ev);
          if (ev.id === this.selectedEventId || this.inspectorTab === 'blocks') {
            this._renderInspector();
          }
        }
        this._updateKPIs();
        this._drawSparkline();
        this._emitStatus();
      });

      es.addEventListener('mode', (e) => {
        const data = JSON.parse(e.data);
        if (data.mode) {
          this.mode = data.mode;
          if (Array.isArray(data.activeBlocks)) this.stats.activeBlocks = data.activeBlocks;
          this._syncModeButtons();
          if (this.scene3d) this.scene3d.setDefenseMode(this.mode);
          this._emitStatus();
          this._renderInspector();
        }
      });

      es.addEventListener('blocks', (e) => {
        const data = JSON.parse(e.data);
        if (Array.isArray(data.activeBlocks)) {
          this.stats.activeBlocks = data.activeBlocks;
          this._updateBlocksTabCount();
          this._renderInspector();
        }
      });

      es.addEventListener('tick', (e) => {
        const data = JSON.parse(e.data);
        if (data.storage) this.storage = data.storage;
        Object.assign(this.stats, {
          uptimeSec: data.uptimeSec,
          activeConnections: data.activeConnections,
          totalRequests: data.totalRequests,
          totalAttacks: data.totalAttacks,
          totalBlocked: data.totalBlocked,
          reqPerSec: data.reqPerSec,
          blockedPerSec: data.blockedPerSec,
          meanResponseMs: data.meanResponseMs,
          surgeActive: Boolean(data.surgeActive),
          breakdown: data.breakdown || this.stats.breakdown,
          activeBlocks: data.activeBlocks || [],
        });
        if (Array.isArray(data.inboundSeries)) this.inboundSeries = data.inboundSeries;
        if (Array.isArray(data.blockedSeries)) this.blockedSeries = data.blockedSeries;
        this._updateKPIs();
        this._drawSparkline();
        if (!this.selectedEventId && this.inspectorTab === 'summary') this._renderInspector();
        this._emitStatus();
      });

      es.addEventListener('error', async () => {
        this._sseFailCount++;
        const ok = await this._fetchSnapshot({ detectNew: true });
        if (ok && this._sseFailCount >= 1) {
          // Hosted serverless mode (e.g. Vercel where /api/telemetry/stream is absent)
          try { es.close(); } catch {}
          this._sse = null;
          this._startPolling();
        } else if (!ok) {
          this._setOffline();
          this._scheduleReconnect();
        }
      });
    } catch {
      this._setOffline();
      this._scheduleReconnect();
    }
  }

  _setOffline() {
    this.online = false;
    this._syncSensorBadge();
    this._emitStatus();
  }

  _syncSensorBadge() {
    this.sensorBadge.classList.remove('offline', 'surge');
    if (!this.online) {
      this.sensorBadge.classList.add('offline');
      this.sensorText.textContent = 'SENSOR OFFLINE · STATIC';
    } else if (this.stats.surgeActive) {
      this.sensorBadge.classList.add('surge');
      this.sensorText.textContent = 'LIVE SENSOR · REAL SURGE';
    } else if (this.storage === 'neon' && this.transport === 'poll') {
      this.sensorText.textContent = 'LIVE · NEON CLOUD';
    } else if (this.storage === 'neon') {
      this.sensorText.textContent = 'LIVE · NEON POSTGRES';
    } else {
      this.sensorText.textContent = 'LIVE SENSOR · REAL TRAFFIC';
    }
  }

  _positionModeSlider() {
    if (!this.modeSlider) return;
    const active = this.container.querySelector(`.seg-btn[data-mode="${this.mode}"]`);
    if (!active || !active.offsetWidth) return;
    this.modeSlider.style.width = `${active.offsetWidth}px`;
    this.modeSlider.style.height = `${active.offsetHeight}px`;
    this.modeSlider.style.transform = `translate3d(${active.offsetLeft}px, ${active.offsetTop}px, 0)`;
    this.modeSlider.dataset.mode = this.mode;
  }

  _syncModeButtons() {
    this.container.querySelectorAll('.seg-btn').forEach((b) => {
      b.classList.toggle('active', b.dataset.mode === this.mode);
    });
    this._positionModeSlider();
  }

  _setActionStatus(text = '', tone = 'cyan') {
    if (this.activityPill && this.activityText) {
      if (text) {
        this.activityText.textContent = text;
        this.activityPill.className = `soc-activity-pill tone-${tone}`;
        this.activityPill.hidden = false;
      } else {
        this.activityPill.hidden = true;
        this.activityText.textContent = '';
      }
    }
    if (this.mapStateEl) {
      if (text) {
        this.mapStateEl.textContent = text.toUpperCase();
        this.mapStateEl.className = `soc-map-hud hud-tr is-deploying tone-${tone}`;
        this.mapStateEl.style.color = '';
      } else {
        this.mapStateEl.className = 'soc-map-hud hud-tr';
        this._updateKPIs();
      }
    }
  }

  _setBtnBusy(btn, busy, busyLabel = null) {
    if (!btn || !btn.isConnected) return;
    if (busy) {
      if (!btn.dataset.origLabel) btn.dataset.origLabel = btn.textContent.trim();
      btn.disabled = true;
      btn.classList.add('is-busy');
      const spin = document.createElement('span');
      spin.className = 'soc-spinner';
      const txt = document.createElement('span');
      txt.textContent = busyLabel || btn.dataset.origLabel;
      btn.replaceChildren(spin, txt);
    } else {
      btn.disabled = false;
      btn.classList.remove('is-busy');
      if (btn.dataset.origLabel) {
        btn.textContent = btn.dataset.origLabel;
      }
    }
  }

  _updateBtnBusyLabel(btn, label) {
    if (!btn || !btn.isConnected) return;
    const span = btn.querySelector('span:last-child');
    if (span) span.textContent = label;
  }

  _spawnLaunchRipple(tone = 'cyan') {
    const color = tone === 'crimson'
      ? (this.theme === 'studio' ? '#dc2626' : '#ff4d6d')
      : tone === 'amber'
        ? (this.theme === 'studio' ? '#d97706' : '#ffb454')
        : (this.theme === 'studio' ? '#0284c7' : '#38e8ff');
    this.ripples.push({ r: 4, alpha: 0.9, color });
    if (this.ripples.length > 16) this.ripples.shift();
    this._lastIdleDraw = 0;
  }

  _ingestRealEvent(ev) {
    if (!ev || !ev.id || this._seenEventIds.has(ev.id)) return;
    this._seenEventIds.add(ev.id);
    this.events.unshift(ev);
    if (this.events.length > 40) this.events.pop();
    if (!this.selectedEventId) this.selectedEventId = ev.id;

    // Mirror real server-confirmed event immediately into KPIs & sparkline
    this.stats.totalRequests = (this.stats.totalRequests || 0) + 1;
    const isAttack = ev.category !== 'ping' || ev.code === 'PING_FLOOD';
    if (isAttack) this.stats.totalAttacks = (this.stats.totalAttacks || 0) + 1;
    if (ev.blocked) this.stats.totalBlocked = (this.stats.totalBlocked || 0) + 1;
    if (!this.stats.breakdown) this.stats.breakdown = { ping: 0, bots: 0, probes: 0, dos: 0, ddos: 0 };
    if (ev.category in this.stats.breakdown) {
      this.stats.breakdown[ev.category] = (this.stats.breakdown[ev.category] || 0) + 1;
    }
    this.inboundSeries[59] = (this.inboundSeries[59] || 0) + 1;
    if (ev.blocked) this.blockedSeries[59] = (this.blockedSeries[59] || 0) + 1;

    this._prependEventRow(ev);
    this._spawnVisualArc(ev);
    this._updateKPIs();
    this._drawSparkline();
    this._renderInspector();
    this._emitStatus();
  }

  async setDefenseMode(mode, allowPrompt = true) {
    const prevMode = this.mode;
    const modeBtn = this.container.querySelector(`.seg-btn[data-mode="${mode}"]`);
    this.sound.playClick();
    if (this.online) {
      if (modeBtn) modeBtn.classList.add('is-busy');
      this._setActionStatus(`Applying ${mode.toUpperCase()} policy...`, 'cyan');
      try {
        const r = await fetch('/api/defense-mode', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ mode }),
        });
        if (r.status === 401) {
          this._setActionStatus('');
          if (allowPrompt && window.__yaAdmin) {
            const ok = await window.__yaAdmin.promptLogin('Admin unlock required to change defense mode.');
            if (ok) return this.setDefenseMode(mode, false);
          }
          this.mode = prevMode;
          this._syncModeButtons();
          return;
        }
        const data = await r.json().catch(() => ({}));
        if (!r.ok || !data.ok) {
          this.toast(data.error || 'Failed to update mode', 'danger');
          this.mode = prevMode;
          this._syncModeButtons();
          return;
        }
      } catch {
        this.toast('Sensor unreachable for defense mode change', 'danger');
        this.mode = prevMode;
        this._syncModeButtons();
        return;
      } finally {
        if (modeBtn) modeBtn.classList.remove('is-busy');
        this._setActionStatus('');
      }
    }
    this.mode = mode;
    this._syncModeButtons();
    if (this.scene3d) this.scene3d.setDefenseMode(mode);
    this._emitStatus();
    if (!this.selectedEventId) this._renderInspector();
  }

  async runLiveTest(kind) {
    if (this._activeOps.has(kind)) return;
    this._activeOps.add(kind);
    const btn = this.container.querySelector(`[data-probe="${kind}"]`);
    const meta = {
      ping: { btn: 'Pinging...', status: 'Sending real HTTP echo ping...', tone: 'cyan' },
      bot: { btn: 'Deploying...', status: 'Deploying sqlmap bot scanner probe...', tone: 'amber' },
      sqli: { btn: 'Injecting...', status: "Deploying SQLi payload (' OR 1=1)...", tone: 'amber' },
      dos: { btn: 'Burst 0/18', status: 'Deploying 18× DoS flood (0/18)...', tone: 'crimson' },
    }[kind] || { btn: 'Sending...', status: `Deploying ${kind} probe...`, tone: 'cyan' };

    this.sound.playClick();
    this._setBtnBusy(btn, true, meta.btn);
    this._setActionStatus(meta.status, meta.tone);
    this._spawnLaunchRipple(meta.tone);

    try {
      let r;
      if (kind === 'ping') {
        const t0 = performance.now();
        r = await fetch(`/api/ping?t=${Date.now()}`);
        if (r.status === 404) throw new Error('offline');
        const data = await r.json().catch(() => ({}));
        const ms = (performance.now() - t0).toFixed(1);
        if (data.event) this._ingestRealEvent(data.event);
        this.toast(`Real ping → HTTP ${r.status} (${ms} ms)`);
      } else if (kind === 'bot') {
        r = await fetch(`/api/probe?agent=scanner&demo=1&t=${Date.now()}`, {
          headers: { 'X-Probe-Agent': 'sqlmap/1.7 (automated-scanner)' },
        });
        if (r.status === 404) throw new Error('offline');
        const data = await r.json().catch(() => ({}));
        if (data.event) this._ingestRealEvent(data.event);
        this.toast(`Bot scanner probe → HTTP ${r.status}`, r.status === 403 ? 'danger' : 'normal');
      } else if (kind === 'sqli') {
        r = await fetch(`/api/probe?id=1'%20OR%201=1--&demo=1&t=${Date.now()}`);
        if (r.status === 404) throw new Error('offline');
        const data = await r.json().catch(() => ({}));
        if (data.event) this._ingestRealEvent(data.event);
        this.toast(`SQLi payload probe → HTTP ${r.status}`, r.status === 403 ? 'danger' : 'normal');
      } else if (kind === 'dos') {
        this.sound.playSurgeAlert();
        const total = 18;
        let completed = 0;
        let limited = 0;
        const reqs = Array.from({ length: total }, (_, i) =>
          fetch(`/api/probe?burst=${i}&demo=1&t=${Date.now()}`)
            .then(async (res) => {
              const data = await res.json().catch(() => ({}));
              completed++;
              if (res.status === 429) limited++;
              this._updateBtnBusyLabel(btn, `Burst ${completed}/${total}`);
              this._setActionStatus(`DoS flood in flight (${completed}/${total} · ${limited} blocked)...`, 'crimson');
              if (data.event) this._ingestRealEvent(data.event);
              return res.status;
            })
            .catch(() => {
              completed++;
              this._updateBtnBusyLabel(btn, `Burst ${completed}/${total}`);
              return 0;
            })
        );
        const results = await Promise.all(reqs);
        if (results.every((s) => s === 0 || s === 404)) throw new Error('offline');
        this.toast(`Real DoS burst: ${total} sent · ${limited} rate-limited (429)`, limited > 0 ? 'danger' : 'normal');
      }
      if (!this.online) {
        const ok = await this._fetchSnapshot();
        if (ok) this._connectSSE();
      } else if (this.transport !== 'sse') {
        this._fetchSnapshot({ detectNew: true });
      }
    } catch {
      this._setOffline();
      this.toast("Live sensor offline — run 'npm start' inside yasin-spatial-os to enable live probes", 'danger');
    } finally {
      this._activeOps.delete(kind);
      this._setBtnBusy(btn, false);
      this._setActionStatus('');
    }
  }

  async banIp(ip, reason = 'Manual SOC Block', allowPrompt = true, triggerBtn = null) {
    this.sound.playClick();
    this._setBtnBusy(triggerBtn, true, 'Banning...');
    this._setActionStatus(`Adding ACL deny rule for ${ip}...`, 'crimson');
    try {
      const r = await fetch('/api/ban', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'ban', ip, reason }),
      });
      if (r.status === 401) {
        this._setActionStatus('');
        if (allowPrompt && window.__yaAdmin) {
          const ok = await window.__yaAdmin.promptLogin(`Admin unlock required to ban ${ip}.`);
          if (ok) return this.banIp(ip, reason, false, triggerBtn);
        }
        return;
      }
      const data = await r.json().catch(() => ({}));
      if (!r.ok || !data.ok) {
        this.toast(data.error || 'Failed to ban IP', 'danger');
        return;
      }
      if (Array.isArray(data.activeBlocks)) this.stats.activeBlocks = data.activeBlocks;
      this._updateBlocksTabCount();
      this._renderInspector();
      this.toast(`Banned ${data.ip} (persistent ACL)`, 'danger');
    } catch {
      this.toast('Sensor unreachable for ban action', 'danger');
    } finally {
      this._setBtnBusy(triggerBtn, false);
      this._setActionStatus('');
    }
  }

  async unbanIp(ip, allowPrompt = true, triggerBtn = null) {
    this.sound.playClick();
    this._setBtnBusy(triggerBtn, true, 'Unbanning...');
    this._setActionStatus(`Removing ACL deny rule for ${ip}...`, 'cyan');
    try {
      const r = await fetch('/api/ban', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'unban', ip }),
      });
      if (r.status === 401) {
        this._setActionStatus('');
        if (allowPrompt && window.__yaAdmin) {
          const ok = await window.__yaAdmin.promptLogin(`Admin unlock required to unban ${ip}.`);
          if (ok) return this.unbanIp(ip, false, triggerBtn);
        }
        return;
      }
      const data = await r.json().catch(() => ({}));
      if (!r.ok || !data.ok) {
        this.toast(data.error || 'Failed to unban IP', 'danger');
        return;
      }
      if (Array.isArray(data.activeBlocks)) this.stats.activeBlocks = data.activeBlocks;
      this._updateBlocksTabCount();
      this._renderInspector();
      this.toast(`Unbanned ${data.ip}`);
    } catch {
      this.toast('Sensor unreachable for unban action', 'danger');
    } finally {
      this._setBtnBusy(triggerBtn, false);
      this._setActionStatus('');
    }
  }

  exportReport(fmt = 'json') {
    this.sound.playClick();
    const now = new Date();
    const pad = (n) => String(n).padStart(2, '0');
    const stamp = `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`;
    let content = '';
    let mime = 'application/json;charset=utf-8';
    let ext = 'json';

    if (fmt === 'csv') {
      ext = 'csv';
      mime = 'text/csv;charset=utf-8';
      const q = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
      const head = ['id', 'time', 'code', 'label', 'severity', 'mitre', 'ip', 'method', 'path', 'statusCode', 'blocked', 'action', 'responseMs', 'rule'].join(',');
      const rows = this.events.map((ev) => [
        ev.id, ev.time, ev.code, ev.label, ev.severity, ev.mitre, ev.ip,
        ev.method, ev.path, ev.statusCode, ev.blocked, ev.action, ev.responseMs, ev.rule,
      ].map(q).join(','));
      content = [head, ...rows].join('\r\n');
    } else {
      content = JSON.stringify({
        exportedAt: now.toISOString(),
        node: TARGET_NODE.id,
        storage: this.storage,
        mode: this.mode,
        stats: this.stats,
        events: this.events,
      }, null, 2);
    }

    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ya-os-soc-report-${stamp}.${ext}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    this.toast(`Exported ${ext.toUpperCase()} incident report (${this.events.length} events)`);
  }

  async clearLogs(allowPrompt = true) {
    this.sound.playClick();
    if (this.online) {
      this._setBtnBusy(this.clearBtn, true, 'Clearing...');
      this._setActionStatus('Resetting Neon telemetry...', 'amber');
      try {
        const r = await fetch('/api/telemetry/clear', { method: 'POST' });
        if (r.status === 401) {
          this._setActionStatus('');
          if (allowPrompt && window.__yaAdmin) {
            const ok = await window.__yaAdmin.promptLogin('Admin unlock required to reset telemetry.');
            if (ok) return this.clearLogs(false);
          }
          return;
        }
        const data = await r.json().catch(() => ({}));
        if (!r.ok || !data.ok) {
          this.toast(data.error || 'Failed to clear telemetry', 'danger');
          return;
        }
        this.mapArcs.length = 0;
        this.ripples.length = 0;
        if (data.snapshot) this._applySnapshot(data.snapshot);
        this.toast('Live telemetry counters & blocklist reset to 0');
      } catch {
      } finally {
        this._setBtnBusy(this.clearBtn, false);
        this._setActionStatus('');
      }
    } else {
      this.events = [];
      this.selectedEventId = null;
      this.mapArcs.length = 0;
      this.ripples.length = 0;
      this._renderFeed();
      this._renderInspector();
    }
  }

  // Backward-compatible hook for terminal & command palette
  triggerSurge() {
    return this.runLiveTest('dos');
  }

  getActiveRules() {
    return this.stats.activeBlocks || [];
  }

  getStats() {
    return { online: this.online, mode: this.mode, ...this.stats };
  }

  setVisible(visible) {
    this.visible = Boolean(visible);
    if (this.visible) {
      this._drawMap(performance.now(), 0.016);
      this._drawSparkline();
    }
  }

  setTheme(theme) {
    this.theme = theme;
    this._rebuildMapCache();
    this._drawSparkline();
  }

  _flashKpi(el, nextText) {
    if (!el) return;
    if (el.textContent === nextText) return;
    el.textContent = nextText;
    const card = el.closest('.soc-kpi');
    if (card) {
      card.classList.remove('kpi-pulse');
      void card.offsetWidth;
      card.classList.add('kpi-pulse');
    }
  }

  _updateKPIs() {
    const surge = Boolean(this.stats.surgeActive);
    const b = this.stats.breakdown || { ping: 0, bots: 0, probes: 0, dos: 0, ddos: 0 };

    document.body.classList.toggle('surge-active', surge);
    if (this.scene3d) this.scene3d.setSurge(surge);
    this._syncSensorBadge();

    this._flashKpi(this.kpiBps, String(this.stats.blockedPerSec || 0));
    this.kpiBps.className = `soc-kpi-val tabular ${surge ? 'crimson' : 'cyan'}`;
    this._flashKpi(this.kpiPbp, `${b.ping} · ${b.bots} · ${b.probes}`);
    this._flashKpi(this.kpiDos, `${b.dos} · ${b.ddos}`);
    this._flashKpi(this.kpiTcp, String(this.stats.activeConnections || 0));
    this.totalEl.textContent = `${(this.stats.totalBlocked || 0).toLocaleString()} BLOCKED`;
    this._updateBlocksTabCount();

    if (surge) {
      this.mapStateEl.textContent = 'ALERT: REAL FLOOD DETECTED';
      this.mapStateEl.style.color = 'var(--crimson)';
    } else if (this.stats.totalAttacks > 0) {
      this.mapStateEl.textContent = `ACTIVE: ${this.stats.totalAttacks} DETECTED`;
      this.mapStateEl.style.color = 'var(--cyan)';
    } else {
      this.mapStateEl.textContent = this.online ? 'POSTURE: STANDBY' : 'SENSOR OFFLINE';
      this.mapStateEl.style.color = '';
    }
  }

  _emitStatus() {
    this.onStatusUpdate({
      online: this.online,
      mode: this.mode,
      surge: Boolean(this.stats.surgeActive),
      attacks: this.stats.totalAttacks || 0,
      blocked: this.stats.totalBlocked || 0,
      bps: this.stats.blockedPerSec || 0,
    });
  }

  _spawnVisualArc(ev) {
    const color = ev.severity === 'critical'
      ? (this.theme === 'studio' ? '#dc2626' : '#ff4d6d')
      : ev.severity === 'high'
        ? (this.theme === 'studio' ? '#d97706' : '#ffb454')
        : ev.severity === 'info'
          ? (this.theme === 'studio' ? '#059669' : '#2ee59d')
          : (this.theme === 'studio' ? '#0284c7' : '#38e8ff');

    // For local loopback hits, project from a nearby edge arc so real local tests remain visible
    const isLocal = !ev.geo || ev.geo.cc === 'LOC';
    const fromLon = isLocal ? 48 + Math.random() * 14 : ev.geo.lon;
    const fromLat = isLocal ? 18 + Math.random() * 14 : ev.geo.lat;

    this.mapArcs.push({
      fromLon,
      fromLat,
      toLon: TARGET_NODE.lon,
      toLat: TARGET_NODE.lat,
      progress: 0,
      speed: ev.category === 'ddos' || ev.category === 'dos' ? 1.3 : 0.85,
      color,
      impacted: false,
    });
    if (this.mapArcs.length > 24) this.mapArcs.shift();

    if (this.scene3d) {
      this.scene3d.triggerAttackArc(ev.severity === 'info' ? 'medium' : ev.severity, { lat: fromLat, lon: fromLon });
    }
  }

  _createEventRowEl(ev) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `soc-event-row ${ev.id === this.selectedEventId ? 'selected' : ''}`;
    btn.dataset.eventId = ev.id;
    const statusCls = ev.blocked ? 'blocked' : 'logged';
    btn.innerHTML = `
      <span class="sev-dot ${this._escapeHtml(ev.severity)}"></span>
      <span class="ev-time tabular">${this._escapeHtml(ev.time)}</span>
      <span class="ev-main">
        <div class="ev-vec">${this._escapeHtml(ev.code)}</div>
        <div class="ev-origin">${this._escapeHtml(ev.ip)} · HTTP ${Number(ev.statusCode) || 0}</div>
      </span>
      <span class="ev-status ${statusCls}">${this._escapeHtml(ev.statusLabel)}</span>
    `;
    return btn;
  }

  _prependEventRow(ev) {
    const empty = this.feedEl.querySelector('.soc-empty-state');
    if (empty) empty.remove();
    const row = this._createEventRowEl(ev);
    row.classList.add('ev-fresh');
    this.feedEl.insertBefore(row, this.feedEl.firstChild);
    setTimeout(() => row.classList.remove('ev-fresh'), 480);
    while (this.feedEl.children.length > 16) {
      this.feedEl.lastElementChild.remove();
    }
  }

  _renderFeed() {
    if (!this.events.length) {
      this.feedEl.innerHTML = `
        <div class="soc-empty-state">
          <div class="soc-empty-title">${this.online ? 'STANDBY · 0 ATTACKS' : 'SENSOR OFFLINE'}</div>
          <div class="soc-empty-sub">
            ${this.online
              ? 'Quiet line. Monitoring real Ping, Bot, SQLi, XSS, Honeypot, DoS & DDoS traffic. Use Live Test above or curl localhost:4173/api/ping.'
              : 'Run node server.mjs to enable the real-time attack sensor and firewall telemetry stream.'}
          </div>
        </div>
      `;
      return;
    }

    const frag = document.createDocumentFragment();
    this.events.slice(0, 16).forEach((ev) => {
      frag.appendChild(this._createEventRowEl(ev));
    });
    this.feedEl.replaceChildren(frag);
  }

  _updateBlocksTabCount() {
    if (!this.blocksTabBtn) return;
    const count = (this.stats.activeBlocks || []).length;
    this.blocksTabBtn.textContent = `BLOCKLIST (${count})`;
  }

  _escapeHtml(s) {
    return String(s ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  async _loadCaptures(allowPrompt = true) {
    try {
      const r = await fetch('/api/admin?captures=1', { cache: 'no-store' });
      if (r.status === 401) {
        this.captures = [];
        this._capturesLoaded = false;
        if (allowPrompt && window.__yaAdmin) {
          const ok = await window.__yaAdmin.promptLogin('Admin unlock required to inspect trapped CTF attacker IPs.');
          if (ok) return this._loadCaptures(false);
        }
        this._renderInspector();
        return;
      }
      const data = await r.json().catch(() => ({}));
      if (r.ok && data.ok) {
        this.captures = Array.isArray(data.captures) ? data.captures : [];
        this._capturesLoaded = true;
        if (this.capturesTabBtn) {
          this.capturesTabBtn.textContent = `TRAPPED (${this.captures.length})`;
        }
        this._renderInspector();
      }
    } catch {
      this.toast('Unable to load trapped captures', 'danger');
    }
  }

  async _deleteCapture(id, btn = null) {
    if (!id) return;
    this._setBtnBusy(btn, true, '...');
    try {
      const r = await fetch('/api/admin', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'delete_capture', id }),
      });
      if (r.status === 401) {
        const ok = await window.__yaAdmin?.promptLogin('Re-authenticate to delete capture.');
        if (ok) return this._deleteCapture(id, btn);
        return;
      }
      const data = await r.json().catch(() => ({}));
      if (r.ok && data.ok) {
        this.captures = this.captures.filter((c) => c.id !== id);
        if (this.capturesTabBtn) {
          this.capturesTabBtn.textContent = `TRAPPED (${this.captures.length})`;
        }
        this._renderInspector();
        this.toast(`Deleted capture #${id}`);
      } else {
        this.toast(data.error || 'Failed to delete capture', 'danger');
      }
    } catch {
      this.toast('Error deleting capture', 'danger');
    } finally {
      this._setBtnBusy(btn, false);
    }
  }

  _renderInspector() {
    const blocks = this.stats.activeBlocks || [];
    const ev = this.events.find((e) => e.id === this.selectedEventId) || this.events[0];

    if (this.inspectorTab === 'captures') {
      if (!window.__yaAdmin?.authenticated) {
        this.insTagEl.textContent = 'LOCKED';
        this.inspectorEl.innerHTML = `
          <div class="soc-empty-state" style="padding:14px 8px;">
            <div class="soc-empty-title" style="color:var(--amber);">ADMIN LOCKED</div>
            <div class="soc-empty-sub">Trapped challenger IPs, Geo/ASN &amp; headers from KHI-VAULT are stored privately in Neon Postgres.</div>
            <button type="button" class="action-btn primary" id="socUnlockCapturesBtn" style="margin-top:6px;">Unlock Trapped IPs</button>
          </div>
        `;
        return;
      }
      const stageMeta = (stage) => {
        if (stage === 'exfil_trapped') return { label: 'EXFIL TRAPPED', cls: 'blocked' };
        if (stage === 'vault_breach') return { label: 'CTF BREACHED', cls: 'logged' };
        if (stage === 'devtools_canary') return { label: 'DEVTOOLS', cls: 'blocked' };
        if (stage === 'dom_tamper') return { label: 'DOM TAMPER', cls: 'blocked' };
        if (stage === 'path_honeypot') return { label: 'PATH TRAP', cls: 'logged' };
        if (stage === 'scanner_tool') return { label: 'SCANNER TOOL', cls: 'blocked' };
        if (stage === 'payload_probe') return { label: 'PAYLOAD PROBE', cls: 'blocked' };
        return { label: String(stage || 'EVENT').toUpperCase(), cls: 'logged' };
      };
      const matchFilter = (c) => {
        if (this.captureFilter === 'devtools') return c.stage === 'devtools_canary' || c.stage === 'dom_tamper';
        if (this.captureFilter === 'scanners') return c.stage === 'path_honeypot' || c.stage === 'scanner_tool' || c.stage === 'payload_probe';
        if (this.captureFilter === 'ctf') return c.stage === 'vault_breach' || c.stage === 'exfil_trapped';
        return true;
      };
      const filteredCaps = this.captures.filter(matchFilter);
      this.insTagEl.textContent = `${this.captures.length} TRAPPED`;
      this.inspectorEl.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;margin-bottom:6px;flex-wrap:wrap;">
          <div class="cap-filters">
            <button type="button" class="chip cap-filter-chip ${this.captureFilter === 'all' ? 'active' : ''}" data-cap-filter="all">ALL</button>
            <button type="button" class="chip cap-filter-chip ${this.captureFilter === 'devtools' ? 'active' : ''}" data-cap-filter="devtools">DEVTOOLS</button>
            <button type="button" class="chip cap-filter-chip ${this.captureFilter === 'scanners' ? 'active' : ''}" data-cap-filter="scanners">SCANNERS</button>
            <button type="button" class="chip cap-filter-chip ${this.captureFilter === 'ctf' ? 'active' : ''}" data-cap-filter="ctf">CTF</button>
          </div>
          <button type="button" class="ins-inline-btn" id="socRefreshCapturesBtn">Refresh</button>
        </div>
        <div class="ins-block-list">
          ${filteredCaps.length
            ? filteredCaps.map((c) => {
              const when = c.createdAt ? new Date(c.createdAt).toLocaleString() : '—';
              const loc = `${c.geo?.city || 'Unknown'} (${c.geo?.cc || 'EXT'}) · ${c.geo?.asn || 'PUBLIC-IP'}`;
              const sm = stageMeta(c.stage);
              return `
                <div class="cap-row">
                  <div class="cap-head">
                    <span class="ins-block-ip tabular">${this._escapeHtml(c.ip)}</span>
                    <span class="ev-status ${sm.cls}">${this._escapeHtml(sm.label)}</span>
                  </div>
                  <div class="cap-meta">${this._escapeHtml(c.handle)} · ${this._escapeHtml(loc)}</div>
                  <div class="cap-meta">${this._escapeHtml(when)}${c.elapsedSec !== null ? ` · ${c.elapsedSec}s` : ''}</div>
                  <div class="cap-ua">${this._escapeHtml(c.ua)}</div>
                  <div class="cap-actions">
                    <button type="button" class="ins-inline-btn" data-copy-ip="${this._escapeHtml(c.ip)}">Copy IP</button>
                    <button type="button" class="ins-inline-btn danger" data-ban-ip="${this._escapeHtml(c.ip)}" data-ban-reason="${this._escapeHtml(sm.label)}">Ban IP</button>
                    <button type="button" class="ins-inline-btn" data-del-cap="${Number(c.id)}">Delete</button>
                  </div>
                </div>
              `;
            }).join('')
            : `<div class="soc-empty-sub" style="padding:12px 4px;text-align:center;">${this._capturesLoaded ? 'No matching captures.' : 'Loading trapped captures...'}</div>`}
        </div>
      `;
      return;
    }

    if (this.inspectorTab === 'blocks') {
      this.insTagEl.textContent = `${blocks.length} ACTIVE`;
      this.inspectorEl.innerHTML = `
        <form class="ins-ban-form" id="socBanForm">
          <input type="text" class="field-input ins-ban-ip" id="socBanIpInput" placeholder="IP to ban (e.g. 203.0.113.55)" autocomplete="off" />
          <input type="text" class="field-input ins-ban-reason" id="socBanReasonInput" placeholder="Reason" value="Manual SOC Block" autocomplete="off" />
          <button type="submit" class="ins-inline-btn danger">Ban IP</button>
        </form>
        <div class="ins-block-list">
          ${blocks.length
            ? blocks.map((b) => `
              <div class="ins-block-row">
                <div class="ins-block-main">
                  <div class="ins-block-top">
                    <span class="ins-block-ip tabular">${this._escapeHtml(b.ip)}</span>
                    <span class="ev-status ${b.manual ? 'blocked' : 'logged'}">${b.manual ? 'MANUAL' : `TTL ${b.ttlSec ?? 0}s`}</span>
                  </div>
                  <div class="ins-block-reason">${this._escapeHtml(b.reason)}</div>
                </div>
                <button type="button" class="ins-inline-btn" data-unban-ip="${this._escapeHtml(b.ip)}">Unban</button>
              </div>
            `).join('')
            : '<div class="soc-empty-sub" style="padding:12px 4px;text-align:center;">No active IP bans. Add an IP above or click Ban IP on any event.</div>'}
        </div>
      `;
      return;
    }

    if (this.inspectorTab === 'raw') {
      if (!ev) {
        this.insTagEl.textContent = 'NO FRAME';
        this.inspectorEl.innerHTML = `<div class="ins-rule-box">No captured HTTP frames yet. Trigger a real Ping, Bot, or SQLi probe to inspect headers like Wireshark.</div>`;
        return;
      }
      this.insTagEl.textContent = ev.id;
      const hdrEntries = Object.entries(ev.headers || {});
      const headerLines = hdrEntries.length
        ? hdrEntries.map(([k, v]) => `${k}: ${v}`).join('\n')
        : '(no diagnostic headers captured)';
      const rawText = [
        `${ev.method} ${ev.path} HTTP/1.1`,
        headerLines,
        '',
        `--- SENSOR RESPONSE ---`,
        `HTTP/1.1 ${ev.statusCode} ${ev.statusLabel}`,
        `X-YAOS-Vector: ${ev.code} (${ev.mitre})`,
        `X-YAOS-Action: ${ev.action}`,
        `X-YAOS-Latency: ${ev.responseMs} ms`,
        `X-YAOS-Rule: ${ev.rule}`,
      ].join('\n');
      this.inspectorEl.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px;">
          <span class="ins-k">WIRESHARK-STYLE HTTP FRAME</span>
          <button type="button" class="ins-inline-btn" id="socCopyRawFrame">Copy Frame</button>
        </div>
        <pre class="ins-raw-frame" id="socRawFramePre">${this._escapeHtml(rawText)}</pre>
      `;
      return;
    }

    if (!ev) {
      this.insTagEl.textContent = 'STANDBY';
      this.inspectorEl.innerHTML = `
        <div class="ins-kv"><span class="ins-k">SENSOR</span><span class="ins-v ${this.online ? 'emerald' : 'amber'}">${this.online ? (this.storage === 'neon' ? 'NEON POSTGRES' : 'LISTENING') : 'OFFLINE'}</span></div>
        <div class="ins-kv"><span class="ins-k">NODE</span><span class="ins-v cyan">${TARGET_NODE.id}</span></div>
        <div class="ins-kv"><span class="ins-k">ENFORCEMENT</span><span class="ins-v">${this.mode.toUpperCase()}</span></div>
        <div class="ins-kv"><span class="ins-k">REQUESTS</span><span class="ins-v tabular">${this.stats.totalRequests}</span></div>
        <div class="ins-kv"><span class="ins-k">ACTIVE BLOCKS</span><span class="ins-v tabular">${blocks.length}</span></div>
        <div class="ins-kv"><span class="ins-k">UPTIME</span><span class="ins-v tabular">${fmtUptime(this.stats.uptimeSec)}</span></div>
        <div class="ins-rule-box">No active threat events. Real detections appear here with IP, HTTP headers, MITRE ATT&amp;CK ID, and firewall rule.</div>
      `;
      return;
    }

    const sevClass = ev.severity === 'critical' ? 'crimson' : ev.severity === 'high' ? 'amber' : ev.severity === 'info' ? 'emerald' : 'cyan';
    const isBanned = blocks.some((b) => b.ip === ev.ip);
    this.insTagEl.textContent = ev.id;
    this.inspectorEl.innerHTML = `
      <div class="ins-kv"><span class="ins-k">VECTOR</span><span class="ins-v ${sevClass}">${this._escapeHtml(ev.label)}</span></div>
      <div class="ins-kv"><span class="ins-k">MITRE / HTTP</span><span class="ins-v cyan">${this._escapeHtml(ev.mitre)} · ${this._escapeHtml(ev.method)} ${ev.statusCode}</span></div>
      <div class="ins-kv">
        <span class="ins-k">SOURCE IP</span>
        <span class="ins-v tabular" style="display:inline-flex;align-items:center;gap:6px;">
          ${this._escapeHtml(ev.ip)} (${this._escapeHtml(ev.geo?.asn || 'LOCAL')})
          ${isBanned
            ? `<button type="button" class="ins-inline-btn" data-unban-ip="${this._escapeHtml(ev.ip)}">Unban</button>`
            : `<button type="button" class="ins-inline-btn danger" data-ban-ip="${this._escapeHtml(ev.ip)}" data-ban-reason="${this._escapeHtml(ev.code)}">Ban IP</button>`}
        </span>
      </div>
      <div class="ins-kv"><span class="ins-k">PATH</span><span class="ins-v">${this._escapeHtml(ev.path)}</span></div>
      <div class="ins-kv"><span class="ins-k">USER-AGENT</span><span class="ins-v">${this._escapeHtml(ev.ua)}</span></div>
      <div class="ins-kv"><span class="ins-k">LATENCY</span><span class="ins-v amber tabular">${ev.responseMs} ms · ${this._escapeHtml(ev.action)}</span></div>
      <div class="ins-rule-box">${this._escapeHtml(ev.rule)}</div>
    `;
  }

  _resizeCanvases() {
    const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
    const mr = this.mapFrame.getBoundingClientRect();
    if (mr.width > 10 && mr.height > 10) {
      this.mapWidth = Math.round(mr.width);
      this.mapHeight = Math.round(mr.height);
      this.mapCanvas.width = Math.round(mr.width * dpr);
      this.mapCanvas.height = Math.round(mr.height * dpr);
      this.mapCtx.setTransform(dpr, 0, 0, dpr, 0, 0);
      this._rebuildMapCache();
    }

    const sr = this.sparkCanvas.getBoundingClientRect();
    if (sr.width > 10 && sr.height > 10) {
      this.sparkW = Math.round(sr.width);
      this.sparkH = Math.round(sr.height);
      this.sparkCanvas.width = Math.round(sr.width * dpr);
      this.sparkCanvas.height = Math.round(sr.height * dpr);
      this.sparkCtx.setTransform(dpr, 0, 0, dpr, 0, 0);
      this._drawSparkline();
    }
    this._positionModeSlider();
  }

  _rebuildMapCache() {
    const w = this.mapWidth;
    const h = this.mapHeight;
    if (!w || !h) return;

    this.mapCache.width = w;
    this.mapCache.height = h;
    const ctx = this.mapCache.getContext('2d');
    ctx.clearRect(0, 0, w, h);

    ctx.strokeStyle = this.theme === 'studio' ? 'rgba(15, 23, 42, 0.06)' : 'rgba(148, 197, 255, 0.055)';
    ctx.lineWidth = 1;
    for (let x = 0; x <= w; x += Math.max(44, w / 8)) {
      ctx.beginPath();
      ctx.moveTo(x, 0);
      ctx.lineTo(x, h);
      ctx.stroke();
    }
    for (let y = 0; y <= h; y += Math.max(36, h / 4)) {
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    }

    const step = Math.max(7, Math.min(10, Math.round(w / 62)));
    ctx.fillStyle = this.theme === 'studio' ? 'rgba(15, 23, 42, 0.24)' : 'rgba(148, 197, 255, 0.28)';
    for (let y = 6; y < h - 4; y += step) {
      const lat = 78 - (y / h) * (78 + 56);
      for (let x = 6; x < w - 4; x += step) {
        const lon = (x / w) * 360 - 180;
        for (let p = 0; p < LAND_POLYGONS.length; p++) {
          if (pointInPoly(lon, lat, LAND_POLYGONS[p])) {
            ctx.beginPath();
            ctx.arc(x, y, step * 0.2, 0, Math.PI * 2);
            ctx.fill();
            break;
          }
        }
      }
    }
    this._drawMap(performance.now(), 0);
  }

  _drawMap(now, dt) {
    const ctx = this.mapCtx;
    const w = this.mapWidth;
    const h = this.mapHeight;
    if (!w || !h) return;

    ctx.clearRect(0, 0, w, h);
    ctx.drawImage(this.mapCache, 0, 0);

    const surge = Boolean(this.stats.surgeActive);
    const targetPt = projectLonLat(TARGET_NODE.lon, TARGET_NODE.lat, w, h);
    const accent = surge
      ? '#ff4d6d'
      : this.mode === 'ids'
        ? (this.theme === 'studio' ? '#d97706' : '#ffb454')
        : this.mode === 'zerotrust'
          ? (this.theme === 'studio' ? '#059669' : '#2ee59d')
          : (this.theme === 'studio' ? '#0284c7' : '#38e8ff');

    // Update & draw real arcs ONLY (zero shadowBlur passes)
    for (let i = this.mapArcs.length - 1; i >= 0; i--) {
      const a = this.mapArcs[i];
      a.progress += dt * a.speed * 0.95;
      const p0 = projectLonLat(a.fromLon, a.fromLat, w, h);
      const p2 = targetPt;
      const dist = Math.hypot(p2.x - p0.x, p2.y - p0.y);
      const p1 = {
        x: (p0.x + p2.x) * 0.5,
        y: Math.min(p0.y, p2.y) - Math.min(h * 0.42, Math.max(24, dist * 0.34)),
      };

      const head = Math.min(1, a.progress);
      const tail = Math.max(0, a.progress - 0.38);
      const alpha = a.progress > 1 ? Math.max(0, 1 - (a.progress - 1) * 2.8) : 0.92;

      ctx.globalAlpha = alpha;
      ctx.strokeStyle = a.color;
      ctx.lineWidth = surge ? 1.8 : 1.4;
      ctx.beginPath();
      const segs = 14;
      for (let k = 0; k <= segs; k++) {
        const u = tail + (head - tail) * (k / segs);
        const inv = 1 - u;
        const px = inv * inv * p0.x + 2 * inv * u * p1.x + u * u * p2.x;
        const py = inv * inv * p0.y + 2 * inv * u * p1.y + u * u * p2.y;
        if (k === 0) ctx.moveTo(px, py);
        else ctx.lineTo(px, py);
      }
      ctx.stroke();

      // Origin dot
      ctx.fillStyle = a.color;
      ctx.beginPath();
      ctx.arc(p0.x, p0.y, 2.3, 0, Math.PI * 2);
      ctx.fill();

      // Fast halo + bright photon head (replaces shadowBlur)
      const invH = 1 - head;
      const hx = invH * invH * p0.x + 2 * invH * head * p1.x + head * head * p2.x;
      const hy = invH * invH * p0.y + 2 * invH * head * p1.y + head * head * p2.y;
      ctx.globalAlpha = alpha * 0.3;
      ctx.fillStyle = a.color;
      ctx.beginPath();
      ctx.arc(hx, hy, 5.5, 0, Math.PI * 2);
      ctx.fill();
      ctx.globalAlpha = alpha;
      ctx.fillStyle = '#ffffff';
      ctx.beginPath();
      ctx.arc(hx, hy, 2.1, 0, Math.PI * 2);
      ctx.fill();

      if (a.progress >= 1 && !a.impacted) {
        a.impacted = true;
        this.ripples.push({ r: 3, alpha: 0.85, color: a.color });
      }
      if (a.progress >= 1.35) {
        this.mapArcs.splice(i, 1);
      }
    }

    // Impact ripples
    for (let i = this.ripples.length - 1; i >= 0; i--) {
      const rp = this.ripples[i];
      rp.r += dt * (surge ? 52 : 34);
      rp.alpha -= dt * 1.4;
      if (rp.alpha <= 0) {
        this.ripples.splice(i, 1);
        continue;
      }
      ctx.globalAlpha = rp.alpha;
      ctx.strokeStyle = rp.color;
      ctx.lineWidth = 1.4;
      ctx.beginPath();
      ctx.arc(targetPt.x, targetPt.y, rp.r, 0, Math.PI * 2);
      ctx.stroke();
    }

    // Calm rotating radar sonar sweep wedge around Karachi Core (zero shadowBlur)
    const sweepAngle = (now * (surge ? 0.0024 : 0.0011)) % (Math.PI * 2);
    const sweepR = Math.min(w, h) * 0.42;
    ctx.save();
    ctx.globalAlpha = surge ? 0.22 : 0.12;
    ctx.fillStyle = accent;
    ctx.beginPath();
    ctx.moveTo(targetPt.x, targetPt.y);
    ctx.arc(targetPt.x, targetPt.y, sweepR, sweepAngle - 0.42, sweepAngle);
    ctx.closePath();
    ctx.fill();
    ctx.globalAlpha = surge ? 0.45 : 0.24;
    ctx.strokeStyle = accent;
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(targetPt.x, targetPt.y);
    ctx.lineTo(targetPt.x + Math.cos(sweepAngle) * sweepR, targetPt.y + Math.sin(sweepAngle) * sweepR);
    ctx.stroke();
    ctx.restore();

    // Calm Karachi Core standby beacon
    const pulse = Math.sin(now * 0.0038) * 0.5 + 0.5;
    ctx.globalAlpha = 0.22 + pulse * 0.28;
    ctx.strokeStyle = accent;
    ctx.lineWidth = 1.2;
    ctx.beginPath();
    ctx.arc(targetPt.x, targetPt.y, 7 + pulse * 8, 0, Math.PI * 2);
    ctx.stroke();

    ctx.globalAlpha = 0.28;
    ctx.fillStyle = accent;
    ctx.beginPath();
    ctx.arc(targetPt.x, targetPt.y, 7.5, 0, Math.PI * 2);
    ctx.fill();

    ctx.globalAlpha = 1;
    ctx.fillStyle = accent;
    ctx.beginPath();
    ctx.arc(targetPt.x, targetPt.y, 3.6, 0, Math.PI * 2);
    ctx.fill();

    const countText = `ACTIVE VECTORS: ${this.mapArcs.length}`;
    if (countText !== this._lastArcCountText) {
      this._lastArcCountText = countText;
      this.arcCountEl.textContent = countText;
    }
  }

  _drawSparkline() {
    const ctx = this.sparkCtx;
    const w = this.sparkW;
    const h = this.sparkH;
    if (!w || !h) return;

    ctx.clearRect(0, 0, w, h);
    const maxVal = Math.max(4, ...this.inboundSeries, ...this.blockedSeries) * 1.15;

    const drawSeries = (arr, color, fillAlpha) => {
      ctx.beginPath();
      arr.forEach((v, i) => {
        const x = (i / (arr.length - 1)) * w;
        const y = h - 3 - (v / maxVal) * (h - 7);
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.strokeStyle = color;
      ctx.lineWidth = 1.5;
      ctx.stroke();

      ctx.lineTo(w, h);
      ctx.lineTo(0, h);
      ctx.closePath();
      ctx.fillStyle = fillAlpha;
      ctx.fill();
    };

    const cyan = this.theme === 'studio' ? '#0284c7' : '#38e8ff';
    const cyanFill = this.theme === 'studio' ? 'rgba(2, 132, 199, 0.14)' : 'rgba(56, 232, 255, 0.14)';
    const crimson = this.theme === 'studio' ? '#dc2626' : '#ff4d6d';
    const crimsonFill = this.theme === 'studio' ? 'rgba(220, 38, 38, 0.14)' : 'rgba(255, 77, 109, 0.18)';

    drawSeries(this.inboundSeries, cyan, cyanFill);
    drawSeries(this.blockedSeries, crimson, crimsonFill);
  }

  _loop(now) {
    const dt = Math.min((now - this._lastFrameTime) / 1000, 0.05);
    this._lastFrameTime = now;

    if (this.visible && !document.hidden) {
      const hasMotion = this.mapArcs.length > 0 || this.ripples.length > 0;
      if (hasMotion || now - this._lastIdleDraw > 85) {
        this._lastIdleDraw = now;
        this._drawMap(now, dt);
      }
    }

    this._raf = requestAnimationFrame((t) => this._loop(t));
  }

  dispose() {
    cancelAnimationFrame(this._raf);
    this.ro.disconnect();
    this._stopPolling();
    if (this._reconnectTimer) clearTimeout(this._reconnectTimer);
    if (this._sse) this._sse.close();
  }
}
