/* ═══════════════════════════════════════════════════════════════
   YA//OS 3.0 — Main Orchestrator
   Wires 3D Core-X1 · WindowManager · Sentinel SOC · Dock · Palette
   ═══════════════════════════════════════════════════════════════ */

import { PROFILE, APPS_MANIFEST, PROJECTS, SHOWCASE_SPECS, TOPOLOGY_NODES } from './data.js';
import { SoundEngine } from './audio.js';
import { SpatialScene } from './scene3d.js';
import { WindowManager } from './wm.js';
import { TelemetryEngine } from './telemetry.js';
import { CommandPalette } from './palette.js';
import { mountLabsApp } from './labs.js';
import { exportResumePdf } from './resume.js';
import {
  ICONS,
  mountDossierApp,
  mountProjectsApp,
  mountCareerApp,
  mountTerminalApp,
  mountCommsApp,
} from './apps.js';

const sound = new SoundEngine();
const canvasEl = document.getElementById('spatial-canvas');
const workspaceEl = document.getElementById('workspace');
const snapGhostEl = document.getElementById('snapGhost');
const dockEl = document.getElementById('spatialDock');
const toastContainer = document.getElementById('toastContainer');
const mbActiveApp = document.getElementById('mbActiveApp');
const defensePill = document.getElementById('defensePill');
const defenseText = document.getElementById('defenseText');
const defenseRate = document.getElementById('defenseRate');
const clockEl = document.getElementById('mbClock');
const themeBtn = document.getElementById('btnTheme');
const audioBtn = document.getElementById('btnAudio');
const tourBtn = document.getElementById('btnTour');
const tileBtn = document.getElementById('btnTile');
const inspectBtn = document.getElementById('btnInspect');
const cmdBtn = document.getElementById('btnCmd');
const showcaseSpecsEl = document.getElementById('showcaseSpecs');
const topoInspectorEl = document.getElementById('topologyInspector');
const topoNodePillsEl = document.getElementById('topoNodePills');
const shCoreControls = document.getElementById('shCoreControls');
const shTopoControls = document.getElementById('shTopoControls');
const shEyebrow = document.getElementById('shEyebrow');
const shTitle = document.getElementById('shTitle');
const shSub = document.getElementById('shSub');
const shHint = document.getElementById('shHint');
const failoverBtn = document.getElementById('btnFailover');
const bootSplashEl = document.getElementById('bootSplash');
const bootBarFill = document.getElementById('bootBarFill');

const PREFS_KEY = 'ya_os_prefs_v3';
const BOOT_KEY = 'ya_os_booted_v3';

function loadPrefs() {
  try {
    return JSON.parse(localStorage.getItem(PREFS_KEY) || '{}') || {};
  } catch {
    return {};
  }
}
function savePrefs(patch) {
  try {
    const next = { ...loadPrefs(), ...patch };
    localStorage.setItem(PREFS_KEY, JSON.stringify(next));
  } catch {}
}

let currentTheme = 'obsidian';
let showcaseMode = false;
let stageView = 'core';
let failoverActive = false;
let selectedTopoId = 'core-a';
let projectsApi = null;
let terminalApi = null;
let telemetry = null;

function showToast(message, variant = 'normal') {
  const el = document.createElement('div');
  el.className = `toast ${variant}`;
  el.textContent = message;
  toastContainer.appendChild(el);
  setTimeout(() => {
    el.classList.add('out');
    setTimeout(() => el.remove(), 260);
  }, 2400);
}

function copyText(text, label = 'Copied to clipboard') {
  if (navigator.clipboard?.writeText) {
    navigator.clipboard.writeText(text).then(() => {
      sound.playClick();
      showToast(label);
    }).catch(() => fallbackCopy(text, label));
  } else {
    fallbackCopy(text, label);
  }
}

function fallbackCopy(text, label) {
  const ta = document.createElement('textarea');
  ta.value = text;
  document.body.appendChild(ta);
  ta.select();
  try { document.execCommand('copy'); } catch {}
  ta.remove();
  sound.playClick();
  showToast(label);
}

// 0. Global Admin Auth Controller (HttpOnly Cookie Session)
const adminModalEl = document.getElementById('adminModal');
const adminFormEl = document.getElementById('adminModalForm');
const adminDescEl = document.getElementById('adminModalDesc');
const adminPassEl = document.getElementById('adminPasswordInput');
const adminErrEl = document.getElementById('adminModalError');
const adminSubmitEl = document.getElementById('adminModalSubmit');
const adminCancelEl = document.getElementById('adminModalCancel');
const adminCloseEl = document.getElementById('adminModalClose');

let adminResolve = null;

function setAdminState(authenticated) {
  window.__yaAdmin.authenticated = Boolean(authenticated);
  window.dispatchEvent(new CustomEvent('ya:admin-change', {
    detail: { authenticated: window.__yaAdmin.authenticated },
  }));
}

function closeAdminModal(result = false) {
  if (!adminModalEl) return;
  adminModalEl.classList.remove('open');
  adminModalEl.setAttribute('aria-hidden', 'true');
  if (adminPassEl) adminPassEl.value = '';
  if (adminErrEl) {
    adminErrEl.style.display = 'none';
    adminErrEl.textContent = '';
  }
  const done = adminResolve;
  adminResolve = null;
  if (done) done(Boolean(result));
}

window.__yaAdmin = {
  authenticated: false,
  configured: true,
  async check() {
    try {
      const r = await fetch('/api/admin', { cache: 'no-store' });
      if (!r.ok) return false;
      const data = await r.json().catch(() => ({}));
      window.__yaAdmin.configured = Boolean(data.configured);
      setAdminState(Boolean(data.authenticated));
      return window.__yaAdmin.authenticated;
    } catch {
      return false;
    }
  },
  async login(password) {
    const r = await fetch('/api/admin', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'login', password }),
    });
    const data = await r.json().catch(() => ({}));
    if (r.ok && data.ok) {
      setAdminState(true);
      sound.playWindowSnap();
      showToast('Admin controls unlocked (12h session)');
      return { ok: true };
    }
    return { ok: false, error: data.error || 'Authentication failed.' };
  },
  async logout() {
    try {
      await fetch('/api/admin', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'logout' }),
      });
    } catch {}
    setAdminState(false);
    sound.playClick();
    showToast('Admin session locked');
  },
  promptLogin(reason = 'Enter your server ADMIN_PASSWORD to unlock SOC controls and the private Neon inbox.') {
    if (!adminModalEl) return Promise.resolve(false);
    if (window.__yaAdmin.authenticated) return Promise.resolve(true);
    if (adminResolve) adminResolve(false);
    if (adminDescEl) adminDescEl.textContent = reason;
    if (adminErrEl) {
      adminErrEl.style.display = 'none';
      adminErrEl.textContent = '';
    }
    adminModalEl.classList.add('open');
    adminModalEl.setAttribute('aria-hidden', 'false');
    setTimeout(() => adminPassEl?.focus(), 40);
    return new Promise((resolve) => {
      adminResolve = resolve;
    });
  },
};

adminCancelEl?.addEventListener('click', () => closeAdminModal(false));
adminCloseEl?.addEventListener('click', () => closeAdminModal(false));
adminModalEl?.addEventListener('click', (e) => {
  if (e.target === adminModalEl) closeAdminModal(false);
});
adminFormEl?.addEventListener('submit', async (e) => {
  e.preventDefault();
  const pw = adminPassEl?.value || '';
  if (!pw) return;
  adminSubmitEl.disabled = true;
  adminSubmitEl.textContent = 'Verifying...';
  adminErrEl.style.display = 'none';
  try {
    const res = await window.__yaAdmin.login(pw);
    if (res.ok) {
      closeAdminModal(true);
    } else {
      adminErrEl.textContent = res.error;
      adminErrEl.style.display = 'flex';
      adminPassEl.select();
    }
  } catch {
    adminErrEl.textContent = 'Network error reaching /api/admin.';
    adminErrEl.style.display = 'flex';
  } finally {
    adminSubmitEl.disabled = false;
    adminSubmitEl.textContent = 'Unlock';
  }
});

// 0b. Passive DevTools / Inspect-Element Canary Hooks & DOM Guard
window.__internalConfig = Object.freeze({
  debugEndpoint: '/api/internal-debug',
  backupMirror: '/backup.sql',
  stagingConfig: '/api/vault-staging',
  role: 'guest',
});

window.unlockAdminDebug = async () => {
  try {
    await fetch('/api/internal-debug', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ source: 'devtools_console', detail: 'unlockAdminDebug()' }),
    });
  } catch {}
  return { ok: false, message: 'Access denied (incident logged).' };
};

let domTamperReported = false;
function reportDomTamper(detail) {
  if (domTamperReported) return;
  domTamperReported = true;
  fetch('/api/internal-debug', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ source: 'dom_tamper', detail }),
  }).catch(() => {});
}

// 1. Initialize 3D Core-X1 hardware & Fresnel defense shield
const scene3d = new SpatialScene(canvasEl);

const haptic = (ms = 8) => {
  try { if (wm.isMobile()) navigator.vibrate?.(ms); } catch {}
};

let lastSocStatus = null;
function renderDefensePill(status) {
  if (!status) return;
  lastSocStatus = status;
  const { online, mode, surge, attacks, blocked, bps } = status;
  const isMob = wm.isMobile();
  defensePill.classList.remove('mode-ids', 'mode-zerotrust', 'is-surge');
  if (!online) {
    defensePill.classList.add('mode-ids');
    defenseText.textContent = isMob ? 'OFFLINE' : 'SENSOR OFFLINE';
    defenseRate.textContent = 'STATIC MODE';
    wm.setBadge('sentinel', 'OFFLINE');
  } else if (surge) {
    defensePill.classList.add('is-surge');
    defenseText.textContent = isMob ? 'ALERT: FLOOD' : 'ALERT: REAL FLOOD';
    defenseRate.textContent = `${bps} DROP/S`;
    wm.setBadge('sentinel', 'REAL FLOOD');
  } else if (mode === 'ids') {
    defensePill.classList.add('mode-ids');
    defenseText.textContent = isMob
      ? (attacks > 0 ? `IDS: ${attacks} EVT` : 'IDS: QUIET')
      : (attacks > 0 ? `IDS: ${attacks} LOGGED` : 'IDS: STANDBY');
    defenseRate.textContent = `${attacks} EVT`;
    wm.setBadge('sentinel', 'IDS LOG');
  } else if (mode === 'zerotrust') {
    defensePill.classList.add('mode-zerotrust');
    defenseText.textContent = isMob
      ? (blocked > 0 ? `ZT: ${blocked} DROP` : 'ZT: QUIET')
      : (attacks > 0 ? `ZERO-TRUST: ${blocked} DROPPED` : 'ZERO-TRUST: QUIET');
    defenseRate.textContent = `${blocked} DROP`;
    wm.setBadge('sentinel', 'ZERO-TRUST');
  } else {
    defenseText.textContent = isMob
      ? (attacks > 0 ? `SOC: ${attacks} HIT` : 'SOC: READY')
      : (attacks > 0 ? `DEFENSE: ${attacks} DETECTED` : 'STANDBY: 0 THREATS');
    defenseRate.textContent = `${blocked} BLOCKED`;
    wm.setBadge('sentinel', 'LIVE IPS');
  }
}

// 2. Initialize tactile Window Manager
const wm = new WindowManager({
  workspaceEl,
  snapGhostEl,
  manifest: APPS_MANIFEST,
  icons: ICONS,
  sound,
  onFocusChange: (id) => {
    const app = APPS_MANIFEST.find((a) => a.id === id);
    mbActiveApp.textContent = app ? app.shortLabel.toUpperCase() : 'DESKTOP';
    if (id === 'terminal' && !wm.isMobile()) terminalApi?.focusInput();
  },
  onInteractChange: (active) => scene3d.setInteracting(active),
  onEmptyDoubleClick: () => toggleShowcase(),
  onStateChange: (state) => {
    dockEl.querySelectorAll('[data-dock-app]').forEach((btn) => {
      const s = state[btn.dataset.dockApp];
      btn.classList.toggle('is-open', Boolean(s?.open));
      btn.classList.toggle('is-focused', Boolean(s?.focused));
    });
    telemetry?.setVisible(Boolean(state.sentinel?.open) && !showcaseMode);
  },
});

wm.onExitShowcaseRequest = () => toggleShowcase(false);

let themeTransitionTimer = null;
function setTheme(theme, silent = false) {
  currentTheme = theme === 'studio' ? 'studio' : 'obsidian';
  if (!silent) {
    document.documentElement.classList.add('theme-transitioning');
    clearTimeout(themeTransitionTimer);
    themeTransitionTimer = setTimeout(() => {
      document.documentElement.classList.remove('theme-transitioning');
    }, 240);
  }
  document.documentElement.setAttribute('data-theme', currentTheme);
  // Ensure clean immediate custom-property repaint across backdrop-filter layers
  document.body.setAttribute('data-theme', currentTheme);
  document.getElementById('metaThemeColor')?.setAttribute('content', currentTheme === 'studio' ? '#e6ecf4' : '#04070e');
  void document.documentElement.offsetHeight;
  scene3d.setTheme(currentTheme);
  telemetry?.setTheme(currentTheme);
  themeBtn.innerHTML = currentTheme === 'studio' ? ICONS.moon : ICONS.sun;
  themeBtn.title = currentTheme === 'studio' ? 'Switch to Obsidian Spatial Glass' : 'Switch to Titanium Studio Light';
  savePrefs({ theme: currentTheme });
  if (!silent) sound.playClick();
}

function toggleShowcase(forceState = null) {
  const next = forceState === null ? !showcaseMode : Boolean(forceState);
  if (next === showcaseMode) return;
  showcaseMode = next;
  document.body.classList.toggle('showcase-mode', showcaseMode);
  inspectBtn.classList.toggle('active', showcaseMode);
  inspectBtn.querySelector('.mb-btn-inspect-label').textContent = showcaseMode ? 'Exit 3D' : '3D Inspect';
  wm.setShowcaseMode(showcaseMode);
  if (!showcaseMode && stageView !== 'core') {
    setStageView('core');
  }
  scene3d.setShowcaseMode(showcaseMode);
  telemetry?.setVisible(!showcaseMode && Boolean(wm.windows.get('sentinel')?.open));
  sound.playWindowOpen();
}

// 3. Shared app context
const appCtx = {
  sound,
  copyText,
  toast: showToast,
  setTheme,
  toggleShowcase,
  openApp: (id) => wm.open(id),
  triggerSurge: () => telemetry?.triggerSurge(),
  runLiveTest: (kind) => telemetry?.runLiveTest(kind),
  exportResume: () => exportResumePdf({ toast: showToast, sound }),
  getSocRules: () => telemetry?.getActiveRules() || [],
  getSocStats: () => telemetry?.getStats() || { online: false, mode: 'ips', activeConnections: 0, totalRequests: 0, totalAttacks: 0, totalBlocked: 0 },
};

// 4. Mount all 7 spatial apps
mountDossierApp(wm.getBody('dossier'), appCtx);
telemetry = new TelemetryEngine({
  container: wm.getBody('sentinel'),
  scene3d,
  sound,
  toast: showToast,
  onStatusUpdate: (status) => renderDefensePill(status),
});
projectsApi = mountProjectsApp(wm.getBody('projects'), appCtx);
mountCareerApp(wm.getBody('career'), appCtx);
mountLabsApp(wm.getBody('labs'), appCtx);
terminalApi = mountTerminalApp(wm.getBody('terminal'), appCtx);
mountCommsApp(wm.getBody('comms'), appCtx);

// Passive DOM guard: detects manual DevTools tampering on admin buttons while locked
const guardedBtns = [
  document.getElementById('socAdminBtn'),
  document.getElementById('commsInboxBtn'),
].filter(Boolean);
if (guardedBtns.length && typeof MutationObserver !== 'undefined') {
  const domGuard = new MutationObserver((mutations) => {
    if (window.__yaAdmin?.authenticated) return;
    for (const m of mutations) {
      if (m.type === 'attributes' && m.attributeName === 'class') {
        const el = m.target;
        if (el.classList?.contains('unlocked')) {
          el.classList.remove('unlocked');
          reportDomTamper(el.id || 'admin_btn');
        }
      }
    }
  });
  guardedBtns.forEach((el) => domGuard.observe(el, { attributes: true, attributeFilter: ['class'] }));
}

// 5. Render Floating Magnetic Dock
function buildDock() {
  const frag = document.createDocumentFragment();
  APPS_MANIFEST.forEach((app, idx) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'dock-item';
    btn.dataset.dockApp = app.id;
    btn.setAttribute('aria-label', app.shortLabel);
    btn.innerHTML = `
      ${ICONS[app.icon]}
      <span class="dock-label">${app.mobileLabel || app.shortLabel}</span>
      <span class="dock-tooltip">${app.shortLabel} (Alt+${idx + 1})</span>
      <span class="dock-led"></span>
    `;
    btn.addEventListener('click', (e) => {
      haptic(8);
      btn.classList.remove('is-launching');
      void btn.offsetWidth;
      btn.classList.add('is-launching');
      setTimeout(() => btn.classList.remove('is-launching'), 280);
      if (showcaseMode) toggleShowcase(false);
      wm.toggle(app.id, { multi: e.shiftKey });
    });
    frag.appendChild(btn);
  });

  const sep = document.createElement('div');
  sep.className = 'dock-sep';
  frag.appendChild(sep);

  const stageBtn = document.createElement('button');
  stageBtn.type = 'button';
  stageBtn.className = 'dock-item dock-item-action dock-item-util';
  stageBtn.setAttribute('aria-label', '3D Hardware Stage');
  stageBtn.innerHTML = `${ICONS.cube}<span class="dock-tooltip">3D Core-X1</span>`;
  stageBtn.addEventListener('click', () => toggleShowcase());
  frag.appendChild(stageBtn);

  const cmdDockBtn = document.createElement('button');
  cmdDockBtn.type = 'button';
  cmdDockBtn.className = 'dock-item dock-item-util';
  cmdDockBtn.setAttribute('aria-label', 'Command Palette');
  cmdDockBtn.innerHTML = `${ICONS.search}<span class="dock-tooltip">Palette (⌘K)</span>`;
  cmdDockBtn.addEventListener('click', () => palette.open());
  frag.appendChild(cmdDockBtn);

  dockEl.replaceChildren(frag);
}
buildDock();

// Cache dock button centers on build & resize (zero getBoundingClientRect in pointermove!)
let dockItems = [];
let dockCenters = [];
let dockScales = [];
let dockTargetScales = [];
let dockLifts = [];
let dockTargetLifts = [];
let dockRaf = null;
let dockPointerX = null;

function measureDockCenters() {
  dockItems = [...dockEl.querySelectorAll('.dock-item')];
  dockCenters = dockItems.map((el) => {
    const r = el.getBoundingClientRect();
    return r.left + r.width / 2;
  });
  dockScales = dockItems.map(() => 1);
  dockTargetScales = dockItems.map(() => 1);
  dockLifts = dockItems.map(() => 0);
  dockTargetLifts = dockItems.map(() => 0);
}
measureDockCenters();
window.addEventListener('resize', () => {
  measureDockCenters();
  renderDefensePill(lastSocStatus);
});

function stepDockMagnify() {
  let moving = false;
  for (let i = 0; i < dockItems.length; i++) {
    const ds = dockTargetScales[i] - dockScales[i];
    const dl = dockTargetLifts[i] - dockLifts[i];
    dockScales[i] += ds * 0.28;
    dockLifts[i] += dl * 0.28;
    if (Math.abs(ds) > 0.002 || Math.abs(dl) > 0.05) {
      moving = true;
      dockItems[i].style.transform = `translateY(${dockLifts[i].toFixed(2)}px) scale(${dockScales[i].toFixed(3)})`;
    } else {
      dockScales[i] = dockTargetScales[i];
      dockLifts[i] = dockTargetLifts[i];
      dockItems[i].style.transform = dockTargetScales[i] === 1
        ? ''
        : `translateY(${dockLifts[i].toFixed(2)}px) scale(${dockScales[i].toFixed(3)})`;
    }
  }
  dockRaf = moving ? requestAnimationFrame(stepDockMagnify) : null;
}

dockEl.addEventListener('pointermove', (e) => {
  if (wm.isMobile()) return;
  dockPointerX = e.clientX;
  const radius = 108;
  for (let i = 0; i < dockItems.length; i++) {
    const dist = Math.abs(dockPointerX - dockCenters[i]);
    if (dist < radius) {
      const bell = Math.pow(Math.cos((dist / radius) * Math.PI * 0.5), 1.6);
      dockTargetScales[i] = 1 + bell * 0.24;
      dockTargetLifts[i] = -bell * 9;
    } else {
      dockTargetScales[i] = 1;
      dockTargetLifts[i] = 0;
    }
  }
  if (dockRaf === null) dockRaf = requestAnimationFrame(stepDockMagnify);
}, { passive: true });
dockEl.addEventListener('pointerleave', () => {
  dockPointerX = null;
  for (let i = 0; i < dockItems.length; i++) {
    dockTargetScales[i] = 1;
    dockTargetLifts[i] = 0;
  }
  if (dockRaf === null) dockRaf = requestAnimationFrame(stepDockMagnify);
});

// Sync initial dock indicators
wm._emitState();

// 6. Render Option 1 3D Showcase Specs & Presets
showcaseSpecsEl.innerHTML = SHOWCASE_SPECS.map((s) => `
  <div class="sh-spec-card">
    <div class="sh-spec-label">${s.label}</div>
    <div class="sh-spec-value">${s.value}</div>
    <div class="sh-spec-sub">${s.sub}</div>
  </div>
`).join('');

document.querySelectorAll('[data-preset]').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('[data-preset]').forEach((b) => b.classList.toggle('active', b === btn));
    scene3d.setPreset(btn.dataset.preset);
    sound.playClick();
  });
});
document.getElementById('btnShowcaseWave').addEventListener('click', () => {
  telemetry.runLiveTest('dos');
});

// 6b. Interactive 3D Cisco Banking Topology + Live HSRP Failover
function renderTopoInspector(node) {
  if (!node || !topoInspectorEl) return;
  selectedTopoId = node.id;
  const statusText = failoverActive ? node.failoverStatus.failover : node.failoverStatus.normal;
  const statusCls = failoverActive && node.id === 'core-a'
    ? 'crimson'
    : (failoverActive && (node.id === 'core-b' || node.id === 'branch-vlan' || node.id === 'vpn-tunnel'))
      ? 'emerald'
      : 'cyan';
  topoInspectorEl.innerHTML = `
    <div class="topo-ins-head">
      <div>
        <div class="topo-ins-name">${node.name}</div>
        <div class="topo-ins-role">${node.model} · ${node.ip}</div>
      </div>
      <span class="chip ${statusCls}">${statusText}</span>
    </div>
    <div class="ins-kv"><span class="ins-k">ROLE</span><span class="ins-v">${node.role}</span></div>
    <div class="ins-kv"><span class="ins-k">PROTOCOL</span><span class="ins-v cyan">${node.protocol}</span></div>
    <div style="display:flex;justify-content:space-between;align-items:center;margin-top:2px;">
      <span class="ins-k">CISCO IOS CONFIG</span>
      <button type="button" class="ins-inline-btn" id="topoCopyIosBtn">Copy IOS</button>
    </div>
    <pre class="topo-ins-ios">${node.iosConfig}</pre>
  `;
  topoInspectorEl.querySelector('#topoCopyIosBtn')?.addEventListener('click', () => {
    copyText(node.iosConfig, `Copied ${node.name} Cisco IOS config`);
  });
  topoNodePillsEl?.querySelectorAll('[data-topo-node]').forEach((b) => {
    b.classList.toggle('active', b.dataset.topoNode === node.id);
  });
}

function setStageView(view) {
  stageView = view === 'topology' ? 'topology' : 'core';
  const isTopo = stageView === 'topology';
  document.body.classList.toggle('stage-topology', isTopo);
  document.querySelectorAll('[data-stage-view]').forEach((b) => {
    b.classList.toggle('active', b.dataset.stageView === stageView);
  });
  shCoreControls.style.display = isTopo ? 'none' : 'inline-flex';
  shTopoControls.style.display = isTopo ? 'inline-flex' : 'none';
  if (isTopo) {
    shEyebrow.textContent = 'ENTERPRISE BANKING // L2-L3 CISCO TOPOLOGY';
    shTitle.innerHTML = 'HSRP &amp;<br />OSPF CORE.';
    shSub.textContent = 'Click any 3D Cisco device or simulate a CORE-SW-A link failure to watch real-time HSRP promotion and packet bead rerouting.';
    shHint.textContent = 'Click any 3D device to inspect Cisco IOS config · Drag to orbit · Esc to return';
    const node = TOPOLOGY_NODES.find((n) => n.id === selectedTopoId) || TOPOLOGY_NODES[2];
    renderTopoInspector(node);
  } else {
    shEyebrow.textContent = 'MYNEX CORE-X1 // SPATIAL TELEMETRY NODE';
    shTitle.innerHTML = 'YASIN<br />ADNAN.';
    shSub.textContent = 'Anodized titanium network core wrapped in a reactive GLSL Fresnel defense shield. Engineered to represent 5+ years of banking infrastructure resilience, Cisco CCNA routing, and WebGL craft.';
    shHint.textContent = 'Drag to orbit · Scroll to zoom · Press Esc to return to Spatial OS';
  }
  scene3d.setStageView(stageView);
  sound.playClick();
}

function setFailover(active) {
  failoverActive = Boolean(active);
  failoverBtn.classList.toggle('active', failoverActive);
  failoverBtn.textContent = failoverActive ? '✓ Restore Primary Link (CORE-A)' : '⚡ Simulate Link Failure (HSRP)';
  scene3d.setFailover(failoverActive);
  const node = TOPOLOGY_NODES.find((n) => n.id === selectedTopoId) || TOPOLOGY_NODES[2];
  renderTopoInspector(node);
  showToast(
    failoverActive ? 'CORE-SW-A link lost — HSRP promoted CORE-SW-B (<200ms)' : 'Primary CORE-SW-A link restored (HSRP active)',
    failoverActive ? 'danger' : 'normal'
  );
  if (failoverActive) sound.playSurgeAlert();
  else sound.playWindowSnap();
}

scene3d.onTopologyNodeSelect = (node) => {
  renderTopoInspector(node);
  sound.playClick();
};

if (topoNodePillsEl) {
  topoNodePillsEl.innerHTML = TOPOLOGY_NODES.map((n) =>
    `<button type="button" class="sh-pill ${n.id === selectedTopoId ? 'active' : ''}" data-topo-node="${n.id}">${n.name}</button>`
  ).join('');
  topoNodePillsEl.querySelectorAll('[data-topo-node]').forEach((btn) => {
    btn.addEventListener('click', () => {
      scene3d.selectTopologyNode(btn.dataset.topoNode, true);
    });
  });
}

document.querySelectorAll('[data-stage-view]').forEach((btn) => {
  btn.addEventListener('click', () => setStageView(btn.dataset.stageView));
});

failoverBtn.addEventListener('click', () => setFailover(!failoverActive));
renderTopoInspector(TOPOLOGY_NODES[2]);

// 6c. 5-Step Interactive Guided Tour
const tourBanner = document.getElementById('tourBanner');
const tourStepBadge = document.getElementById('tourStepBadge');
const tourTitleEl = document.getElementById('tourTitle');
const tourDescEl = document.getElementById('tourDesc');
const tourPrevBtn = document.getElementById('tourPrevBtn');
const tourNextBtn = document.getElementById('tourNextBtn');
const tourAutoBtn = document.getElementById('tourAutoBtn');
const tourExitBtn = document.getElementById('tourExitBtn');

const TOUR_STEPS = [
  {
    title: 'Dossier // Identity & Impact',
    desc: 'Separate Spatial OS view showcasing 5+ years in banking IT infrastructure, 40% downtime reduction, CCNA 200-301 credentials, and one-click PDF resume export.',
    run: () => {
      if (showcaseMode) toggleShowcase(false);
      wm.open('dossier');
    },
  },
  {
    title: 'Sentinel SOC // Live Neon Postgres Sensor',
    desc: 'Zero fake traffic. Firing a real HTTP Ping + SQLi payload against the edge sensor — inspect raw Wireshark-style headers, block IPs persistently, or export JSON/CSV.',
    run: () => {
      if (showcaseMode) toggleShowcase(false);
      wm.open('sentinel');
      telemetry.runLiveTest('ping');
      setTimeout(() => telemetry.runLiveTest('sqli'), 350);
    },
  },
  {
    title: '3D Cisco Banking Topology // Live HSRP Failover',
    desc: 'Interactive WebGL Cisco enterprise banking topology. Triggering simulated CORE-SW-A link failure so HSRP promotes CORE-SW-B and reroutes live packet beads.',
    run: () => {
      if (!showcaseMode) toggleShowcase(true);
      setStageView('topology');
      if (!failoverActive) setFailover(true);
    },
  },
  {
    title: 'Engineering Labs // AES-256-GCM & CIDR/VLSM',
    desc: 'Real Web Crypto API zero-knowledge encryption sandbox (PBKDF2-SHA256 100k + tamper detection) plus Cisco CIDR wildcard masking & VLSM subnet splitter.',
    run: () => {
      if (failoverActive) setFailover(false);
      if (showcaseMode) toggleShowcase(false);
      wm.open('labs');
    },
  },
  {
    title: 'Archive // 15 Shipped Systems',
    desc: 'All 15 live deployments with split inspector, filters, and search. Use Alt+1–7 to switch apps or ⌘K to jump anywhere instantly.',
    run: () => {
      if (showcaseMode) toggleShowcase(false);
      wm.open('projects');
      projectsApi?.focusProject('p01');
    },
  },
];

let tourIndex = -1;
let tourAutoTimer = null;

function stopTourAuto() {
  if (tourAutoTimer) {
    clearInterval(tourAutoTimer);
    tourAutoTimer = null;
  }
  tourAutoBtn.classList.remove('active');
  tourAutoBtn.textContent = 'Auto';
}

function goTourStep(idx) {
  tourIndex = Math.max(0, Math.min(TOUR_STEPS.length - 1, idx));
  const step = TOUR_STEPS[tourIndex];
  tourStepBadge.textContent = `STEP ${tourIndex + 1} / ${TOUR_STEPS.length}`;
  tourTitleEl.textContent = step.title;
  tourDescEl.textContent = step.desc;
  tourPrevBtn.disabled = tourIndex === 0;
  tourNextBtn.textContent = tourIndex === TOUR_STEPS.length - 1 ? 'Finish' : 'Next';
  tourBanner.classList.add('open');
  step.run();
}

function startTour() {
  stopTourAuto();
  goTourStep(0);
}

function exitTour() {
  stopTourAuto();
  tourIndex = -1;
  tourBanner.classList.remove('open');
  if (failoverActive) setFailover(false);
}

tourBtn.addEventListener('click', () => {
  if (tourIndex >= 0) exitTour();
  else startTour();
});
tourPrevBtn.addEventListener('click', () => goTourStep(tourIndex - 1));
tourNextBtn.addEventListener('click', () => {
  if (tourIndex >= TOUR_STEPS.length - 1) exitTour();
  else goTourStep(tourIndex + 1);
});
tourAutoBtn.addEventListener('click', () => {
  if (tourAutoTimer) {
    stopTourAuto();
  } else {
    tourAutoBtn.classList.add('active');
    tourAutoBtn.textContent = 'Pause';
    tourAutoTimer = setInterval(() => {
      if (tourIndex >= TOUR_STEPS.length - 1) exitTour();
      else goTourStep(tourIndex + 1);
    }, 7000);
  }
});
tourExitBtn.addEventListener('click', exitTour);

// 7. Command Palette
const palette = new CommandPalette({
  backdropEl: document.getElementById('paletteBackdrop'),
  sound,
  getItems: () => {
    const items = [];
    APPS_MANIFEST.forEach((app) => {
      items.push({
        group: 'APPLICATIONS',
        icon: ICONS[app.icon],
        title: `Open ${app.shortLabel}`,
        sub: app.title,
        tag: 'APP',
        run: () => wm.open(app.id),
      });
    });

    items.push(
      {
        group: 'SYSTEM ACTIONS',
        icon: ICONS.play,
        title: 'Start 60s Interactive Guided Tour',
        sub: 'Walk through Dossier, Sentinel SOC, 3D Cisco Topology, Labs & Archive',
        tag: 'TOUR',
        run: () => startTour(),
      },
      {
        group: 'SYSTEM ACTIONS',
        icon: ICONS.download,
        title: 'Export Print-Ready Resume / CV (PDF)',
        sub: 'ATS-friendly single-page CV generated from live portfolio data',
        tag: 'PDF',
        run: () => exportResumePdf({ toast: showToast, sound }),
      },
      {
        group: 'SYSTEM ACTIONS',
        icon: ICONS.cube,
        title: 'Open 3D Cisco Banking Topology (HSRP)',
        sub: 'Inspect 6 Cisco nodes & simulate live link failover in WebGL',
        tag: 'CISCO',
        run: () => {
          if (!showcaseMode) toggleShowcase(true);
          setStageView('topology');
        },
      },
      {
        group: 'SYSTEM ACTIONS',
        icon: ICONS.cube,
        title: showcaseMode ? 'Exit 3D Hardware Showcase' : 'Inspect 3D Core-X1 Showcase',
        sub: 'Toggle Option 1 interactive WebGL inspection stage',
        tag: '3D',
        run: () => toggleShowcase(),
      },
      {
        group: 'SYSTEM ACTIONS',
        icon: ICONS.bolt,
        title: 'Run Live DoS Burst Test (18 req)',
        sub: 'Fire real HTTP requests against rate limiter (429)',
        tag: 'TEST',
        run: () => {
          wm.open('sentinel');
          telemetry.runLiveTest('dos');
        },
      },
      {
        group: 'SYSTEM ACTIONS',
        icon: ICONS.sentinel,
        title: 'Run Real Ping Probe',
        sub: 'Send live HTTP ping to /api/ping',
        tag: 'PING',
        run: () => {
          wm.open('sentinel');
          telemetry.runLiveTest('ping');
        },
      },
      {
        group: 'SYSTEM ACTIONS',
        icon: ICONS.terminal,
        title: 'Clear Live Telemetry Logs',
        sub: 'Reset sensor counters & dynamic blocks to 0',
        tag: 'CLEAR',
        run: () => telemetry.clearLogs(),
      },
      {
        group: 'SYSTEM ACTIONS',
        icon: currentTheme === 'obsidian' ? ICONS.sun : ICONS.moon,
        title: 'Toggle Atmosphere (Obsidian / Titanium Studio)',
        sub: `Current: ${currentTheme === 'obsidian' ? 'Obsidian Spatial Glass' : 'Titanium Studio Light'}`,
        tag: 'THEME',
        run: () => setTheme(currentTheme === 'obsidian' ? 'studio' : 'obsidian'),
      },
      {
        group: 'SYSTEM ACTIONS',
        icon: ICONS.grid,
        title: 'Tile All Open Windows',
        sub: 'Arrange open spatial windows into a clean grid',
        tag: 'LAYOUT',
        run: () => wm.tileVisibleWindows(),
      },
      {
        group: 'SYSTEM ACTIONS',
        icon: ICONS.dossier,
        title: 'Reset Default Workspace',
        sub: 'Show Dossier & 3D Core-X1 stage',
        tag: 'RESET',
        run: () => {
          if (showcaseMode) toggleShowcase(false);
          wm.applyDefaultLayout();
          sound.playWindowSnap();
        },
      },
      {
        group: 'SYSTEM ACTIONS',
        icon: sound.enabled ? ICONS.mute : ICONS.volume,
        title: sound.enabled ? 'Mute Tactile Micro-Audio' : 'Enable Tactile Micro-Audio',
        sub: 'Procedural Web Audio interaction feedback',
        tag: 'AUDIO',
        run: () => {
          const on = sound.toggle();
          audioBtn.innerHTML = on ? ICONS.volume : ICONS.mute;
          audioBtn.classList.toggle('active', on);
          showToast(on ? 'Tactile audio enabled' : 'Tactile audio muted');
        },
      },
      {
        group: 'SYSTEM ACTIONS',
        icon: ICONS.copy,
        title: 'Copy Curl Portfolio Command',
        sub: PROFILE.curlCommand,
        tag: 'COPY',
        run: () => copyText(PROFILE.curlCommand, 'Copied curl command'),
      },
      {
        group: 'SYSTEM ACTIONS',
        icon: ICONS.comms,
        title: 'Copy Email Address',
        sub: PROFILE.contact.email,
        tag: 'COPY',
        run: () => copyText(PROFILE.contact.email, 'Copied email address'),
      }
    );

    PROJECTS.forEach((p) => {
      items.push({
        group: 'PROJECTS ARCHIVE',
        icon: ICONS.projects,
        title: `${p.index} — ${p.title}`,
        sub: p.badge,
        tag: p.year,
        run: () => {
          wm.open('projects');
          projectsApi?.focusProject(p.id);
        },
      });
    });

    return items;
  },
});

// 8. Menubar bindings
document.getElementById('mbBrandBtn').addEventListener('click', () => {
  if (showcaseMode) toggleShowcase(false);
  wm.applyDefaultLayout();
  sound.playWindowSnap();
});

defensePill.addEventListener('click', () => {
  if (showcaseMode) toggleShowcase(false);
  wm.open('sentinel');
});

themeBtn.innerHTML = ICONS.sun;
themeBtn.addEventListener('click', () => {
  setTheme(currentTheme === 'obsidian' ? 'studio' : 'obsidian');
});

audioBtn.innerHTML = ICONS.mute;
audioBtn.addEventListener('click', () => {
  const on = sound.toggle();
  audioBtn.innerHTML = on ? ICONS.volume : ICONS.mute;
  audioBtn.classList.toggle('active', on);
  showToast(on ? 'Tactile audio enabled' : 'Tactile audio muted');
});

tileBtn.addEventListener('click', () => {
  if (showcaseMode) toggleShowcase(false);
  wm.tileVisibleWindows();
});

inspectBtn.addEventListener('click', () => toggleShowcase());
document.getElementById('btnShowcaseExit')?.addEventListener('click', () => {
  haptic(10);
  toggleShowcase(false);
});
cmdBtn.addEventListener('click', () => palette.open());

// 9. Live Karachi Clock (PKT)
const pktFmt = new Intl.DateTimeFormat('en-GB', {
  timeZone: 'Asia/Karachi',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hour12: false,
});
function updateClock() {
  clockEl.textContent = `${pktFmt.format(new Date())} PKT`;
}
updateClock();
setInterval(updateClock, 1000);

// Apply persisted theme preference silently on startup
const savedPrefs = loadPrefs();
if (savedPrefs.theme === 'studio' || savedPrefs.theme === 'obsidian') {
  setTheme(savedPrefs.theme, true);
}

// Sub-second Kernel Boot Splash (once per session, skippable)
function dismissBootSplash() {
  if (!bootSplashEl || bootSplashEl.classList.contains('is-hidden')) return;
  bootSplashEl.classList.add('is-done');
  try { sessionStorage.setItem(BOOT_KEY, '1'); } catch {}
  setTimeout(() => bootSplashEl.classList.add('is-hidden'), 260);
}

let alreadyBooted = false;
try { alreadyBooted = sessionStorage.getItem(BOOT_KEY) === '1'; } catch {}
if (alreadyBooted && bootSplashEl) {
  bootSplashEl.classList.add('is-hidden');
} else if (bootSplashEl) {
  bootSplashEl.addEventListener('click', dismissBootSplash);
  requestAnimationFrame(() => {
    if (bootBarFill) bootBarFill.style.width = '100%';
  });
  setTimeout(dismissBootSplash, 750);
}

// 10. Global keyboard shortcuts
window.addEventListener('keydown', (e) => {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault();
    palette.toggle();
    return;
  }
  if (e.altKey && !e.ctrlKey && !e.metaKey && /^[1-7]$/.test(e.key)) {
    const idx = Number(e.key) - 1;
    const targetApp = APPS_MANIFEST[idx];
    if (targetApp) {
      e.preventDefault();
      if (showcaseMode) toggleShowcase(false);
      wm.open(targetApp.id);
    }
    return;
  }
  if (e.key === 'Escape') {
    if (adminModalEl && adminModalEl.classList.contains('open')) {
      closeAdminModal(false);
    } else if (bootSplashEl && !bootSplashEl.classList.contains('is-hidden')) {
      dismissBootSplash();
    } else if (palette.isOpen) {
      palette.close();
    } else if (tourIndex >= 0) {
      exitTour();
    } else if (showcaseMode) {
      toggleShowcase(false);
    }
  }
});
