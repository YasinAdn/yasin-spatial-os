/* ═══════════════════════════════════════════════════════════════
   YA//OS 3.0 — Spatial Apps Renderer & Interactive Controllers
   Dossier · Projects · Career · ya-shell Terminal · Comms
   ═══════════════════════════════════════════════════════════════ */

import { PROFILE, CURL_TEXT, EXPERIENCE, SKILL_GROUPS, PROJECTS } from './data.js';
import { calculateSubnet, generateStrongPassword, computeHashSuite } from './labs.js';

function escapeHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export const ICONS = {
  dossier: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M5 20a7 7 0 0 1 14 0"/></svg>`,
  sentinel: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>`,
  projects: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>`,
  career: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="7" width="20" height="14" rx="2"/><path d="M16 7V5a2 2 0 0 0-2-2h-4a2 2 0 0 0-2 2v2"/><path d="M2 13h20"/></svg>`,
  terminal: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>`,
  comms: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>`,
  labs: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M9 3h6"/><path d="M10 3v6l-5.5 9.5A2 2 0 0 0 6.2 21h11.6a2 2 0 0 0 1.7-2.5L14 9V3"/><path d="M7.5 15h9"/></svg>`,
  download: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>`,
  play: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="6 4 20 12 6 20 6 4"/></svg>`,
  cube: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><polyline points="3.27 6.96 12 12.01 20.73 6.96"/><line x1="12" y1="22.08" x2="12" y2="12"/></svg>`,
  search: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>`,
  bolt: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>`,
  sun: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32l1.41 1.41M2 12h2m16 0h2M4.93 19.07l1.41-1.41m11.32-11.32l1.41-1.41"/></svg>`,
  moon: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>`,
  volume: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><path d="M15.54 8.46a5 5 0 0 1 0 7.07"/><path d="M19.07 4.93a10 10 0 0 1 0 14.14"/></svg>`,
  mute: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><line x1="23" y1="9" x2="17" y2="15"/><line x1="17" y1="9" x2="23" y2="15"/></svg>`,
  grid: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="18" rx="1"/><rect x="14" y="3" width="7" height="8" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>`,
  copy: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>`,
  ext: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/></svg>`,
};

function renderProceduralPreview(proj) {
  const type = proj.previewType || 'ecommerce';
  const meta = {
    vault: { kicker: 'ZERO-KNOWLEDGE VAULT', label: 'AES-256-GCM · PBKDF2' },
    ecommerce: { kicker: 'FULL-STACK STOREFRONT', label: 'CATALOG · CART · CHECKOUT' },
    hardware: { kicker: 'WORKSTATION DEMO', label: 'RIG BUILDER · SPECS' },
    realestate: { kicker: 'PROPERTY PLATFORM', label: 'LISTINGS · INQUIRIES' },
  }[type] || { kicker: 'WEB APPLICATION', label: proj.badge };

  return `
    <div class="proc-preview ${type}">
      <div class="proc-grid-lines"></div>
      <div class="proc-label" style="position:relative;z-index:1;">${meta.kicker}</div>
      <div class="proc-center">
        <div class="proc-title">${proj.title}</div>
        <div class="proc-label">${meta.label}</div>
        <div class="proc-bars">
          <span style="width:42%"></span>
          <span style="width:24%"></span>
          <span style="width:16%"></span>
        </div>
      </div>
    </div>
  `;
}

/* ── 1. DOSSIER APP ── */
export function mountDossierApp(container, ctx) {
  container.innerHTML = `
    <div class="dossier-stack">
      <div class="dossier-hero">
        <div class="portrait-card">
          <img src="${PROFILE.portrait}" alt="${PROFILE.name}" fetchpriority="high" decoding="async" />
          <span class="portrait-corner pc-tl"></span>
          <span class="portrait-corner pc-tr"></span>
          <span class="portrait-corner pc-bl"></span>
          <span class="portrait-corner pc-br"></span>
          <span class="portrait-status"><span class="portrait-status-dot"></span>ONLINE</span>
        </div>
        <div class="dossier-identity">
          <div class="dossier-eyebrow">SYS://IDENTITY_VERIFIED</div>
          <h1 class="dossier-name">${PROFILE.name}</h1>
          <div class="dossier-role-line"><span id="dossierRoleText"></span><span class="role-caret"></span></div>
          <div class="dossier-meta">
            <span><b>LOC:</b> ${PROFILE.location}</span>
            <span><b>EDU:</b> ${PROFILE.education}</span>
            <span><b>COORD:</b> ${PROFILE.coordinates}</span>
          </div>
        </div>
      </div>

      <div class="kpi-grid-4">
        ${PROFILE.metrics.map((m) => `
          <div class="kpi-tile ${m.accent}">
            <div class="kpi-val tabular">${m.value}</div>
            <div class="kpi-lbl">${m.label}</div>
          </div>
        `).join('')}
      </div>

      <div class="dossier-bio">
        ${PROFILE.bio.map((p) => `<p>${p}</p>`).join('')}
      </div>

      <div class="curl-bar">
        <span class="curl-prompt">$</span>
        <code class="curl-code">${PROFILE.curlCommand}</code>
        <button type="button" class="curl-copy" id="dossierCurlCopy">COPY</button>
      </div>

      <div class="dossier-actions">
        <button type="button" class="action-btn primary" data-go="projects">${ICONS.projects}<span>Open Projects (15)</span></button>
        <button type="button" class="action-btn" data-go="sentinel">${ICONS.sentinel}<span>Live SOC Telemetry</span></button>
        <button type="button" class="action-btn" id="dossierInspect3d">${ICONS.cube}<span>Inspect 3D Core</span></button>
        <button type="button" class="action-btn" data-go="comms">${ICONS.comms}<span>Direct Comms</span></button>
      </div>
      <div class="dossier-cv-row">
        <button type="button" class="action-btn" id="dossierExportCv" style="width:100%;">${ICONS.download}<span>Export Print-Ready Resume / CV (PDF)</span></button>
      </div>
    </div>
  `;

  // Kinetic typewriter role cycle
  const roleEl = container.querySelector('#dossierRoleText');
  let rIdx = 0;
  let cIdx = 0;
  let deleting = false;
  const stepType = () => {
    const word = PROFILE.roles[rIdx];
    if (!deleting) {
      cIdx++;
      roleEl.textContent = word.slice(0, cIdx);
      if (cIdx >= word.length) {
        deleting = true;
        setTimeout(stepType, 2100);
        return;
      }
      setTimeout(stepType, 55);
    } else {
      cIdx--;
      roleEl.textContent = word.slice(0, cIdx);
      if (cIdx <= 0) {
        deleting = false;
        rIdx = (rIdx + 1) % PROFILE.roles.length;
        setTimeout(stepType, 320);
        return;
      }
      setTimeout(stepType, 32);
    }
  };
  stepType();

  container.querySelector('#dossierCurlCopy').addEventListener('click', () => {
    ctx.copyText(PROFILE.curlCommand, 'Copied curl command');
  });
  container.querySelectorAll('[data-go]').forEach((btn) => {
    btn.addEventListener('click', () => {
      ctx.openApp(btn.dataset.go);
    });
  });
  container.querySelector('#dossierInspect3d').addEventListener('click', () => {
    ctx.toggleShowcase(true);
  });
  container.querySelector('#dossierExportCv').addEventListener('click', () => {
    ctx.exportResume?.();
  });
}

/* ── 2. PROJECTS ARCHIVE APP ── */
const FILTER_DEFS = [
  { id: 'all', label: 'All (15)' },
  { id: 'featured', label: 'Featured' },
  { id: 'webgl', label: '3D & WebGL' },
  { id: 'security', label: 'Security & Infra' },
  { id: 'ecommerce', label: 'E-Commerce' },
  { id: 'brand', label: 'Web & Brand' },
];

export function mountProjectsApp(container, ctx) {
  let activeFilter = 'all';
  let searchQuery = '';
  let selectedId = PROJECTS[0].id;

  container.innerHTML = `
    <div class="projects-root">
      <div class="proj-toolbar">
        <div class="proj-filters" id="projFilters">
          ${FILTER_DEFS.map((f) => `
            <button type="button" class="chip ${f.id === 'all' ? 'active' : ''}" data-filter="${f.id}">${f.label}</button>
          `).join('')}
        </div>
        <label class="proj-search">
          ${ICONS.search}
          <input type="text" id="projSearchInput" placeholder="Search builds, stack..." autocomplete="off" />
        </label>
      </div>

      <div class="proj-split">
        <div class="proj-grid-scroll" id="projGrid"></div>
        <aside class="proj-inspector" id="projInspector"></aside>
      </div>
    </div>
  `;

  const gridEl = container.querySelector('#projGrid');
  const inspectorEl = container.querySelector('#projInspector');
  const searchEl = container.querySelector('#projSearchInput');

  const getFiltered = () => {
    const q = searchQuery.trim().toLowerCase();
    return PROJECTS.filter((p) => {
      const catOk = activeFilter === 'all' || p.categories.includes(activeFilter);
      if (!catOk) return false;
      if (!q) return true;
      return (
        p.title.toLowerCase().includes(q) ||
        p.badge.toLowerCase().includes(q) ||
        p.desc.toLowerCase().includes(q) ||
        p.tags.some((t) => t.toLowerCase().includes(q))
      );
    });
  };

  const renderInspector = () => {
    const p = PROJECTS.find((x) => x.id === selectedId) || PROJECTS[0];
    inspectorEl.innerHTML = `
      <div class="pi-media">
        ${p.image
          ? `<img src="${p.image}" alt="${p.title}" decoding="async" />`
          : renderProceduralPreview(p)}
      </div>
      <div class="pi-body">
        <div class="pi-top">
          <span class="chip cyan">${p.index} · ${p.year}</span>
          <span class="chip emerald">${p.badge}</span>
        </div>
        <h3 class="pi-title">${p.title}</h3>
        <p class="pi-desc">${p.desc}</p>
        <div class="pi-tags">
          ${p.tags.map((t) => `<span class="chip">${t}</span>`).join('')}
        </div>
        <div class="pi-actions">
          <a href="${p.url}" target="_blank" rel="noopener noreferrer" class="action-btn primary" style="flex:1;">
            <span>Launch Live Deployment</span>${ICONS.ext}
          </a>
          <button type="button" class="action-btn" id="piCopyUrl" title="Copy URL">${ICONS.copy}</button>
        </div>
      </div>
    `;
    inspectorEl.querySelector('#piCopyUrl').addEventListener('click', () => {
      ctx.copyText(p.url, `Copied ${p.title} URL`);
    });
    inspectorEl.classList.remove('pi-refresh');
    void inspectorEl.offsetWidth;
    inspectorEl.classList.add('pi-refresh');
  };

  const renderGrid = () => {
    const list = getFiltered();
    if (!list.length) {
      gridEl.innerHTML = `<div class="palette-empty" style="grid-column:1/-1;">No projects match "${escapeHtml(searchQuery)}".</div>`;
      return;
    }
    if (!list.some((p) => p.id === selectedId)) {
      selectedId = list[0].id;
    }

    const frag = document.createDocumentFragment();
    list.forEach((p) => {
      const card = document.createElement('button');
      card.type = 'button';
      card.className = `proj-card ${p.id === selectedId ? 'selected' : ''}`;
      card.innerHTML = `
        <div class="proj-thumb">
          ${p.image ? `<img src="${p.image}" alt="${p.title}" loading="lazy" decoding="async" />` : renderProceduralPreview(p)}
          <span class="proj-thumb-idx">${p.index}</span>
          ${p.overlayTag ? `<span class="proj-thumb-overlay">${p.overlayTag}</span>` : ''}
        </div>
        <div class="proj-card-body">
          <div class="proj-card-title">${p.title}</div>
          <div class="proj-card-badge">${p.badge}</div>
        </div>
      `;
      card.addEventListener('click', () => {
        selectedId = p.id;
        ctx.sound.playClick();
        gridEl.querySelectorAll('.proj-card').forEach((el, idx) => {
          el.classList.toggle('selected', list[idx]?.id === selectedId);
        });
        renderInspector();
        if (window.innerWidth <= 900) {
          container.scrollTo({ top: 0, behavior: 'smooth' });
        }
      });
      frag.appendChild(card);
    });
    gridEl.replaceChildren(frag);
    renderInspector();
  };

  container.querySelectorAll('[data-filter]').forEach((btn) => {
    btn.addEventListener('click', () => {
      activeFilter = btn.dataset.filter;
      container.querySelectorAll('[data-filter]').forEach((b) => b.classList.toggle('active', b === btn));
      ctx.sound.playClick();
      renderGrid();
    });
  });

  searchEl.addEventListener('input', () => {
    searchQuery = searchEl.value;
    renderGrid();
  });

  renderGrid();

  return {
    focusProject(id) {
      activeFilter = 'all';
      searchQuery = '';
      searchEl.value = '';
      container.querySelectorAll('[data-filter]').forEach((b) => b.classList.toggle('active', b.dataset.filter === 'all'));
      selectedId = id;
      renderGrid();
    },
  };
}

/* ── 3. CAREER & CAPABILITIES APP ── */
export function mountCareerApp(container, ctx) {
  let tab = 'all';

  container.innerHTML = `
    <div class="career-root">
      <div class="career-tabs">
        <button type="button" class="chip active" data-tab="all">Overview</button>
        <button type="button" class="chip" data-tab="timeline">Experience (4)</button>
        <button type="button" class="chip" data-tab="skills">Capabilities (5)</button>
        <button type="button" class="chip cyan career-cv-btn" id="careerExportCv">${ICONS.download}<span>Export CV PDF</span></button>
      </div>
      <div class="career-grid" id="careerGrid">
        <div class="tl-list" id="careerTimeline">
          <div class="section-kicker">01 // CAREER TIMELINE</div>
          ${EXPERIENCE.map((e) => `
            <article class="tl-card">
              <div class="tl-head">
                <div>
                  <h3 class="tl-role">${e.role}</h3>
                  <div class="tl-company">${e.company}${e.via ? ` <span class="tl-via">via ${e.via}</span>` : ''}</div>
                </div>
                <span class="tl-period tabular">${e.period}</span>
              </div>
              <span class="tl-highlight">${e.highlight}</span>
              <ul class="tl-points">
                ${e.points.map((pt) => `<li>${pt}</li>`).join('')}
              </ul>
              <div class="tl-tags">${e.tags.map((t) => `<span>${t}</span>`).join('')}</div>
            </article>
          `).join('')}
        </div>

        <div class="skills-list" id="careerSkills">
          <div class="section-kicker">02 // TECHNICAL CAPABILITIES</div>
          ${SKILL_GROUPS.map((g) => `
            <div class="skill-card">
              <div class="sk-top">
                <h3 class="sk-title">${g.title}</h3>
                <span class="sk-code tabular">${g.code} · ${g.level}%</span>
              </div>
              <div class="sk-meter"><div class="sk-meter-fill ${g.accent}" style="width:${g.level}%"></div></div>
              <div class="sk-pills">
                ${g.items.map((it) => `<span class="sk-pill ${it.core ? 'core' : ''}">${it.name}</span>`).join('')}
              </div>
            </div>
          `).join('')}
        </div>
      </div>
    </div>
  `;

  const grid = container.querySelector('#careerGrid');
  const tl = container.querySelector('#careerTimeline');
  const sk = container.querySelector('#careerSkills');

  container.querySelectorAll('[data-tab]').forEach((btn) => {
    btn.addEventListener('click', () => {
      tab = btn.dataset.tab;
      container.querySelectorAll('[data-tab]').forEach((b) => b.classList.toggle('active', b === btn));
      tl.style.display = tab === 'skills' ? 'none' : '';
      sk.style.display = tab === 'timeline' ? 'none' : '';
      grid.style.gridTemplateColumns = tab === 'all' ? '' : '1fr';
      ctx.sound.playClick();
    });
  });

  container.querySelector('#careerExportCv').addEventListener('click', () => {
    ctx.exportResume?.();
  });
}

/* ── 4. INTERACTIVE TERMINAL (ya-shell) ── */
const QUICK_CMDS = ['whoami', 'pwgen 24', 'hash abc', 'dig cloudflare.com', 'sslcheck neon.tech', 'subnet 10.24.10.0/26', 'help'];

export function mountTerminalApp(container, ctx) {
  container.innerHTML = `
    <div class="term-root">
      <div class="term-chips">
        ${QUICK_CMDS.map((c) => `<button type="button" class="term-chip" data-cmd="${c}">${c}</button>`).join('')}
      </div>
      <div class="term-output" id="termOut"></div>
      <form class="term-input-row" id="termForm">
        <span class="term-prompt">yasin@ya-os:~$</span>
        <input type="text" class="term-input" id="termInput" placeholder="type a command (try: help)" autocomplete="off" spellcheck="false" enterkeyhint="send" autocapitalize="none" autocorrect="off" />
        <button type="submit" class="term-send-btn" aria-label="Run command">↵</button>
      </form>
    </div>
  `;

  const out = container.querySelector('#termOut');
  const form = container.querySelector('#termForm');
  const input = container.querySelector('#termInput');
  const history = [];
  let histIdx = -1;

  const print = (text, cls = '') => {
    const div = document.createElement('div');
    div.className = `term-line ${cls}`;
    div.textContent = text;
    out.appendChild(div);
    out.scrollTop = out.scrollHeight;
  };

  print('YA//OS 3.0 Secure Shell — Connected to KHI-CORE-01 (TLS 1.3)', 'cyan');
  print('Type "help" for available commands, or click a quick-command chip above.', 'muted');
  print('');

  const runCommand = (raw) => {
    const cmdLine = raw.trim();
    if (!cmdLine) return;
    history.push(cmdLine);
    histIdx = history.length;
    print(`yasin@ya-os:~$ ${cmdLine}`, 'cmd');

    const lower = cmdLine.toLowerCase();
    const parts = lower.split(/\s+/);
    const base = parts[0];

    if (base === 'clear') {
      out.innerHTML = '';
      return;
    }

    if (base === 'help') {
      print('Available commands:', 'cyan');
      print('  whoami                 Identity & certification summary');
      print('  about                  Professional profile & impact metrics');
      print('  curl                   Render curl.txt banner from base portfolio');
      print('  skills                 List networking, cybersecurity & WebGL stack');
      print('  exp                    Print career timeline');
      print('  projects               List all 15 shipped systems');
      print('  open <app>             Launch app (dossier|sentinel|projects|career|labs|comms)');
      print('  subnet <cidr>          Calculate Cisco mask, wildcard & usable host range');
      print('  pwgen [len]            Generate strong CSPRNG password (8-64) + entropy');
      print('  hash <text>            Compute MD5/NTLM/SHA-1/SHA-256/SHA-512 (Hashcat -m)');
      print('  dig <domain>           Live DNS lookup (A, AAAA, MX, NS, SPF, DMARC)');
      print('  sslcheck <domain>      Live TLS certificate & HTTP security header grade');
      print('  nmap [host]            Enumerate staging services & exposed ports');
      print('  decode <base64>        Decode base64 operator tokens inline');
      print('  vault-login <u> <pin>  Authenticate to KHI-VAULT-01 staging enclave');
      print('  vault-exfil            Exfiltrate /root artifacts from active shell');
      print('  ctf | challenge        Launch Red-Team CTF briefing (OPERATION: KHI-VAULT)');
      print('  cv | resume            Export print-ready PDF Resume / CV');
      print('  ping khi-core-01       Real HTTP ping probe with measured RTT');
      print('  netstat                Live TCP socket & sensor counts');
      print('  show ip route          Cisco IOS routing table snapshot');
      print('  show access-lists      Live active dynamic IP blocks from sensor');
      print('  test ping|bot|sqli|dos Send real HTTP probe against live firewall');
      print('  threat burst           Alias for real HTTP DoS burst test');
      print('  theme dark|light       Switch Obsidian Glass / Titanium Studio theme');
      print('  inspect 3d             Enter Option 1 3D Hardware Showcase mode');
      print('  contact                Print direct contact channels');
      print('  clear                  Clear terminal buffer');
      return;
    }

    if (base === 'whoami') {
      print(`${PROFILE.name} — ${PROFILE.roles[0]}`, 'emerald');
      print(`LOC: ${PROFILE.location} | EDU: ${PROFILE.education}`);
      print(`IMPACT: 5+ yrs banking infra · 40% downtime ↓ · 250+ daily issues resolved`);
      return;
    }

    if (base === 'about') {
      PROFILE.bio.forEach((p) => print(p, 'muted'));
      return;
    }

    if (base === 'curl') {
      print(CURL_TEXT, 'cyan');
      return;
    }

    if (base === 'skills') {
      SKILL_GROUPS.forEach((g) => {
        print(`[${g.title}] (${g.level}%)`, 'amber');
        print(`  ${g.items.map((i) => i.name).join(' · ')}`);
      });
      return;
    }

    if (base === 'exp') {
      EXPERIENCE.forEach((e) => {
        print(`${e.period}  ${e.role} @ ${e.company}${e.via ? ` (via ${e.via})` : ''}`, 'cyan');
        print(`  ★ ${e.highlight}`, 'emerald');
      });
      return;
    }

    if (base === 'projects') {
      PROJECTS.forEach((p) => {
        print(`${p.index}  ${p.title.padEnd(24, ' ')} ${p.url}`, p.featured ? 'emerald' : '');
      });
      return;
    }

    if (base === 'open' && parts[1]) {
      const target = parts[1];
      const valid = ['dossier', 'sentinel', 'projects', 'career', 'labs', 'terminal', 'comms'];
      if (valid.includes(target)) {
        ctx.openApp(target);
        print(`Launching ${target}...`, 'emerald');
      } else {
        print(`Unknown app "${target}". Valid: ${valid.join(', ')}`, 'crimson');
      }
      return;
    }

    if (base === 'subnet') {
      const cidr = cmdLine.split(/\s+/)[1] || '10.24.10.0/26';
      const res = calculateSubnet(cidr, 4);
      if (!res.ok) {
        print(res.error, 'crimson');
      } else {
        print(`CIDR Block     : ${res.cidr} (${res.classification})`, 'cyan');
        print(`Network        : ${res.network}   Broadcast: ${res.broadcast}`);
        print(`Subnet Mask    : ${res.subnetMask}   Cisco Wildcard: ${res.wildcardMask}`, 'emerald');
        print(`Usable Range   : ${res.firstUsable} – ${res.lastUsable} (${res.usableHosts.toLocaleString()} hosts)`, 'amber');
      }
      return;
    }

    if (base === 'pwgen') {
      const len = Number(parts[1]) || 24;
      const res = generateStrongPassword({ length: len });
      print(`Password (${res.password.length} chars): ${res.password}`, 'emerald');
      print(`Entropy: ${res.entropy} bits [${res.tier}] · Crack @ 100 GH/s: ${res.crackTime}`, 'cyan');
      return;
    }

    if (base === 'hash') {
      const text = cmdLine.slice(4).trim();
      if (!text) {
        print('Usage: hash <text>', 'crimson');
        return;
      }
      print(`Computing Hashcat digests for "${text}"...`, 'muted');
      computeHashSuite(text).then((list) => {
        list.filter((x) => ['md5', 'ntlm', 'sha1', 'sha256', 'sha512'].includes(x.id)).forEach((r) => {
          print(`${r.name.padEnd(7, ' ')} (-m ${r.mode.padEnd(4, ' ')}): ${r.hash}`, r.id === 'sha256' ? 'emerald' : 'cyan');
        });
      });
      return;
    }

    if (base === 'dig' || base === 'sslcheck') {
      const domain = cmdLine.split(/\s+/)[1] || 'portfolioyasin.vercel.app';
      print(`Querying /api/netcheck for "${domain}"...`, 'muted');
      (async () => {
        try {
          const r = await fetch(`/api/netcheck?domain=${encodeURIComponent(domain)}`);
          const d = await r.json();
          if (!r.ok || !d.ok) {
            print(d.error || 'Audit failed', 'crimson');
            return;
          }
          if (base === 'dig') {
            print(`; LIVE DNS (${d.domain}) [saved: ${d.storage}]`, 'cyan');
            print(`A      : ${(d.dns?.a || []).join(', ') || '—'}`, 'emerald');
            print(`AAAA   : ${(d.dns?.aaaa || []).join(', ') || '—'}`);
            print(`NS     : ${(d.dns?.ns || []).join(', ') || '—'}`);
            print(`MX     : ${(d.dns?.mx || []).join(', ') || '—'}`, 'amber');
            print(`SPF    : ${d.dns?.spf || 'Not configured'}`);
            print(`DMARC  : ${d.dns?.dmarc || 'Not configured'}`);
          } else {
            const tls = d.tls || {};
            print(`SSL/TLS AUDIT (${d.domain}) · Grade ${d.grade} (${d.score}/100) [saved: ${d.storage}]`, d.score >= 70 ? 'emerald' : 'amber');
            print(`Protocol : ${tls.protocol || '—'} | Cipher: ${tls.cipher || '—'}`, 'cyan');
            print(`Issuer   : ${tls.issuer || '—'} | Valid To: ${tls.validTo || '—'} (${tls.daysLeft ?? '—'} days left)`);
            print(`HTTP     : ${d.httpStatus} (${d.latencyMs} ms) | Server: ${d.server}`);
          }
        } catch {
          print('Failed to reach /api/netcheck.', 'crimson');
        }
      })();
      return;
    }

    if (base === 'ctf' || base === 'challenge') {
      ctx.openApp('labs');
      print('OPERATION: KHI-VAULT — Check /robots.txt or run "nmap khi-core-01" to start recon.', 'amber');
      return;
    }

    if (base === 'nmap') {
      const host = cmdLine.split(/\s+/)[1] || 'khi-core-01';
      print(`Starting Nmap 7.95 scan on ${host}...`, 'cyan');
      print('PORT     STATE  SERVICE        VERSION');
      print('443/tcp  open   https          TLS 1.3 (X-KHI-Node: /robots.txt)', 'emerald');
      print('8443/tcp open   khi-vault-stg  /api/vault-staging (backup exposed?)', 'amber');
      print('Nmap done: 1 IP address scanned (hint: check /robots.txt or Labs -> Red-Team CTF)', 'muted');
      return;
    }

    if (base === 'decode') {
      const tok = cmdLine.split(/\s+/)[1];
      if (!tok) {
        print('Usage: decode <base64>', 'crimson');
        return;
      }
      try {
        print(`Decoded: ${atob(tok)}`, 'emerald');
      } catch {
        print('Invalid Base64 string.', 'crimson');
      }
      return;
    }

    if (base === 'vault-login') {
      const tokens = cmdLine.split(/\s+/);
      const user = tokens[1] || '';
      const pin = tokens[2] || '';
      const handle = tokens[3] || 'shell-user';
      if (!user || !pin) {
        print('Usage: vault-login <username> <pin> [handle]', 'crimson');
        return;
      }
      print(`POST /api/vault-auth as ${user}...`, 'muted');
      (async () => {
        try {
          const r = await fetch('/api/vault-auth', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ action: 'login', username: user, pin, handle }),
          });
          const d = await r.json().catch(() => ({}));
          if (!r.ok || !d.ok) {
            print(d.error || 'Access denied.', 'crimson');
            return;
          }
          window.__yaCtfCapId = d.captureId;
          window.__yaCtfPin = pin;
          window.__yaCtfHandle = handle;
          if (d.event) window.dispatchEvent(new CustomEvent('ya:ctf-trapped', { detail: d.event }));
          print(d.sessionBanner, 'emerald');
          print(d.motd, 'cyan');
          (d.files || []).forEach((f) => print(`  ${f.perms}  ${f.size.padEnd(6, ' ')}  ${f.name}`));
          print('Run "vault-exfil" to retrieve root_flag.txt.', 'amber');
        } catch {
          print('Failed to reach /api/vault-auth.', 'crimson');
        }
      })();
      return;
    }

    if (base === 'vault-exfil') {
      print('Exfiltrating /root/root_flag.txt from KHI-VAULT-01...', 'muted');
      (async () => {
        try {
          const r = await fetch('/api/vault-auth', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              action: 'exfil',
              captureId: window.__yaCtfCapId || null,
              pin: window.__yaCtfPin || '',
              handle: window.__yaCtfHandle || 'shell-user',
            }),
          });
          const d = await r.json().catch(() => ({}));
          if (!r.ok || !d.ok) {
            print(d.error || 'Exfil denied — authenticate via vault-login first.', 'crimson');
            return;
          }
          if (d.event) window.dispatchEvent(new CustomEvent('ya:ctf-trapped', { detail: d.event }));
          const fp = d.fingerprint || {};
          print('[SENTINEL COUNTER-INTRUSION // HONEYPOT TRIPPED]', 'crimson');
          print(`Capture Ref : ${d.captureRef} (Total trapped: ${d.totalTrapped})`, 'amber');
          print(`Logged IP   : ${fp.ip} · ${fp.city} (${fp.cc}) · ${fp.asn}`, 'crimson');
          print(`Trophy Flag : ${d.trophyFlag}`, 'emerald');
        } catch {
          print('Failed to reach /api/vault-auth.', 'crimson');
        }
      })();
      return;
    }

    if (base === 'cv' || base === 'resume') {
      ctx.exportResume?.();
      print('Prepared ATS-friendly print-ready CV/Resume (select "Save as PDF").', 'emerald');
      return;
    }

    if (lower.startsWith('ping')) {
      print('PING khi-core-01 via /api/ping (3 real HTTP probes)...', 'muted');
      (async () => {
        for (let i = 1; i <= 3; i++) {
          const t0 = performance.now();
          try {
            const r = await fetch(`/api/ping?seq=${i}&t=${Date.now()}`);
            const ms = (performance.now() - t0).toFixed(2);
            const data = await r.json().catch(() => ({}));
            print(`Reply #${i} from ${data.ip || 'KHI-CORE-01'}: status=${r.status} time=${ms} ms`, r.ok ? 'emerald' : 'crimson');
          } catch {
            print(`Reply #${i}: sensor unreachable (run node server.mjs)`, 'crimson');
            return;
          }
        }
        print('--- Live ping probe complete ---', 'cyan');
      })();
      return;
    }

    if (base === 'netstat') {
      const s = ctx.getSocStats();
      print(`Sensor: ${s.online ? 'ONLINE (SSE)' : 'OFFLINE'} | Mode: ${s.mode.toUpperCase()} | Active TCP sockets: ${s.activeConnections}`, 'cyan');
      print(`Totals: ${s.totalRequests} req · ${s.totalAttacks} attacks · ${s.totalBlocked} blocked`, 'emerald');
      print('Proto  Local Address         State       Service');
      print('tcp    127.0.0.1:4173        LISTEN      ya-os-sensor (HTTP + SSE)', 'emerald');
      print('tcp    0.0.0.0:179           ESTABLISHED bgp-peer-as45595', 'cyan');
      return;
    }

    if (lower === 'show ip route') {
      print('Codes: C - connected, O - OSPF, B - BGP, * - candidate default', 'muted');
      print('B*   0.0.0.0/0 [20/0] via 203.99.48.1, 14w2d, TenGigE0/0/1', 'cyan');
      print('C    10.24.0.0/24 is directly connected, Vlan10 (BANKING_CORE)', 'emerald');
      print('O    10.24.10.0/24 [110/2] via 10.24.0.2, 09:14:22, Vlan120', 'emerald');
      print('O    10.24.50.0/24 [110/10] via 10.24.0.5, 04:08:11, Tunnel0 (IPSec)', 'amber');
      return;
    }

    if (lower === 'show access-lists') {
      const rules = ctx.getSocRules();
      if (!rules.length) {
        print('Extended IP access list EDGE_IN: 0 active dynamic blocks (clean line).', 'emerald');
      } else {
        print('Extended IP access list EDGE_IN (live dynamic blocks from sensor):', 'cyan');
        rules.forEach((r, idx) => {
          print(`  ${(idx + 1) * 10} ${r.rule} [${r.reason}]`, 'amber');
        });
      }
      return;
    }

    if (lower.startsWith('test ')) {
      const kind = parts[1];
      if (['ping', 'bot', 'sqli', 'dos'].includes(kind)) {
        ctx.openApp('sentinel');
        ctx.runLiveTest(kind);
        print(`Sent real HTTP "${kind}" probe to live edge sensor.`, 'amber');
      } else {
        print('Usage: test ping | bot | sqli | dos', 'crimson');
      }
      return;
    }

    if (lower === 'threat burst' || lower === 'surge') {
      ctx.openApp('sentinel');
      ctx.runLiveTest('dos');
      print('! Sent 18 real HTTP requests to exercise live DoS rate limiter (429).', 'crimson');
      return;
    }

    if (lower === 'theme dark' || lower === 'theme obsidian') {
      ctx.setTheme('obsidian');
      print('Atmosphere switched to Obsidian Spatial Glass.', 'cyan');
      return;
    }

    if (lower === 'theme light' || lower === 'theme studio') {
      ctx.setTheme('studio');
      print('Atmosphere switched to Titanium Studio Light.', 'cyan');
      return;
    }

    if (lower === 'inspect 3d' || lower === '3d') {
      ctx.toggleShowcase(true);
      print('Entering 3D Hardware Showcase mode...', 'cyan');
      return;
    }

    if (base === 'contact') {
      print(`Email    : ${PROFILE.contact.email}`, 'emerald');
      print(`Phone    : ${PROFILE.contact.phone}`);
      print(`WhatsApp : ${PROFILE.contact.whatsapp}`);
      print(`LinkedIn : ${PROFILE.contact.linkedin}`);
      print(`GitHub   : ${PROFILE.contact.github}`);
      return;
    }

    print(`ya-shell: command not found: ${cmdLine}. Type "help".`, 'crimson');
  };

  form.addEventListener('submit', (e) => {
    e.preventDefault();
    runCommand(input.value);
    input.value = '';
  });

  input.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowUp' && history.length > 0) {
      e.preventDefault();
      histIdx = Math.max(0, histIdx - 1);
      input.value = history[histIdx] || '';
    } else if (e.key === 'ArrowDown' && history.length > 0) {
      e.preventDefault();
      histIdx = Math.min(history.length, histIdx + 1);
      input.value = history[histIdx] || '';
    }
  });

  container.querySelectorAll('.term-chip').forEach((chip) => {
    chip.addEventListener('click', () => {
      runCommand(chip.dataset.cmd);
      ctx.sound.playClick();
    });
  });

  return {
    focusInput() {
      setTimeout(() => input.focus(), 60);
    },
  };
}

/* ── 5. DIRECT COMMS APP ── */
export function mountCommsApp(container, ctx) {
  const channels = [
    { label: 'EMAIL', val: PROFILE.contact.email, href: `mailto:${PROFILE.contact.email}`, copy: PROFILE.contact.email, openLabel: 'Compose' },
    { label: 'PHONE', val: PROFILE.contact.phone, href: PROFILE.contact.phoneHref, copy: PROFILE.contact.phone, openLabel: 'Call' },
    { label: 'WHATSAPP', val: 'Direct Chat · +92-300-2303760', href: PROFILE.contact.whatsapp, copy: PROFILE.contact.whatsapp, openLabel: 'Open Chat' },
    { label: 'LINKEDIN', val: PROFILE.contact.linkedinLabel, href: PROFILE.contact.linkedin, copy: PROFILE.contact.linkedin, openLabel: 'Profile' },
    { label: 'GITHUB', val: PROFILE.contact.githubLabel, href: PROFILE.contact.github, copy: PROFILE.contact.github, openLabel: 'Repos' },
    { label: 'LOCATION', val: `${PROFILE.location} (${PROFILE.coordinates})`, href: null, copy: PROFILE.location, openLabel: null },
  ];

  container.innerHTML = `
    <div class="comms-root">
      <div class="comms-banner">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
          <div class="comms-headline">Let's build something resilient.</div>
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
            <span class="comms-db-pill">NEON POSTGRES · LIVE INBOX</span>
            <button type="button" class="soc-admin-btn" id="commsInboxBtn" title="Open private Neon Postgres message inbox">🔒 Admin Inbox</button>
          </div>
        </div>
        <div class="comms-sub">Cisco network architecture, security audits, or flagship 3D web experiences — send a direct message straight to Neon Postgres or reach out on any channel below.</div>
      </div>

      <div class="comms-grid">
        ${channels.map((ch, idx) => `
          <div class="comms-card">
            <div class="comms-card-top">
              <span class="comms-label">${ch.label}</span>
            </div>
            <div class="comms-val">${ch.val}</div>
            <div class="comms-actions">
              <button type="button" class="chip" data-copy-idx="${idx}">${ICONS.copy}<span>Copy</span></button>
              ${ch.href ? `<a href="${ch.href}" target="_blank" rel="noopener noreferrer" class="chip cyan"><span>${ch.openLabel}</span> ↗</a>` : ''}
            </div>
          </div>
        `).join('')}
      </div>

      <form class="dispatch-box" id="dispatchForm">
        <div class="section-kicker" style="margin-bottom:2px;">DIRECT MESSAGE INBOX (SAVED TO NEON POSTGRES)</div>
        <input type="text" id="dispWebsite" name="website" class="hp-trap" tabindex="-1" autocomplete="off" aria-hidden="true" />
        <div class="dispatch-row-3">
          <input type="text" class="field-input" id="dispName" placeholder="Your name" required />
          <input type="email" class="field-input" id="dispEmail" placeholder="Email (optional, for reply)" />
          <input type="text" class="field-input" id="dispTopic" placeholder="Topic (e.g. Cisco Audit)" required />
        </div>
        <textarea class="field-textarea" id="dispMsg" placeholder="Brief message or project scope..." required></textarea>
        <div class="dispatch-actions">
          <button type="submit" class="action-btn primary" id="dispNeonBtn">Send Direct (Neon DB)</button>
          <button type="button" class="action-btn" id="dispEmailBtn">Open Email Client</button>
          <button type="button" class="action-btn" id="dispWhatsApp">Open in WhatsApp ↗</button>
        </div>
        <div class="disp-receipt" id="dispReceipt" style="display:none;"></div>
      </form>

      <section class="comms-inbox-panel" id="commsInboxPanel" style="display:none;" aria-label="Private Admin Inbox">
        <div class="comms-inbox-head">
          <span class="section-kicker" style="margin:0;">PRIVATE NEON INBOX</span>
          <div style="display:flex;gap:6px;align-items:center;">
            <button type="button" class="ins-inline-btn" id="commsInboxRefresh">Refresh</button>
            <button type="button" class="ins-inline-btn" id="commsInboxLock">Lock</button>
            <button type="button" class="ins-inline-btn" id="commsInboxClose">Close</button>
          </div>
        </div>
        <div class="comms-inbox-list" id="commsInboxList"></div>
      </section>
    </div>
  `;

  container.querySelectorAll('[data-copy-idx]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const ch = channels[Number(btn.dataset.copyIdx)];
      ctx.copyText(ch.copy, `Copied ${ch.label}`);
    });
  });

  const buildMsg = () => {
    const name = container.querySelector('#dispName').value.trim() || 'Visitor';
    const email = container.querySelector('#dispEmail').value.trim();
    const topic = container.querySelector('#dispTopic').value.trim() || 'Inquiry';
    const msg = container.querySelector('#dispMsg').value.trim() || 'Hi Yasin, I would like to connect.';
    return { name, email, topic, msg };
  };

  const receiptEl = container.querySelector('#dispReceipt');
  const neonBtn = container.querySelector('#dispNeonBtn');

  container.querySelector('#dispatchForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const { name, email, topic, msg } = buildMsg();
    neonBtn.disabled = true;
    neonBtn.textContent = 'Saving...';
    receiptEl.style.display = 'none';
    try {
      const website = container.querySelector('#dispWebsite')?.value || '';
      const r = await fetch('/api/contact', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, email, topic, message: msg, website }),
      });
      const data = await r.json();
      if (!r.ok || !data.ok) {
        receiptEl.className = 'disp-receipt fail';
        receiptEl.textContent = data.error || 'Failed to save message.';
        receiptEl.style.display = 'block';
        ctx.toast(data.error || 'Could not send message', 'danger');
      } else {
        receiptEl.className = 'disp-receipt ok';
        receiptEl.textContent = `Message saved to ${data.storage === 'neon' ? 'Neon Postgres' : 'inbox'} · Receipt #${data.receiptId}`;
        receiptEl.style.display = 'block';
        container.querySelector('#dispMsg').value = '';
        ctx.toast(`Saved to Neon Postgres (#${data.receiptId})`);
        ctx.sound.playWindowSnap();
      }
    } catch {
      receiptEl.className = 'disp-receipt fail';
      receiptEl.textContent = 'Network error reaching /api/contact.';
      receiptEl.style.display = 'block';
    } finally {
      neonBtn.disabled = false;
      neonBtn.textContent = 'Send Direct (Neon DB)';
    }
  });

  container.querySelector('#dispEmailBtn').addEventListener('click', () => {
    const { name, topic, msg } = buildMsg();
    const mailto = `mailto:${PROFILE.contact.email}?subject=${encodeURIComponent(`[${topic}] from ${name}`)}&body=${encodeURIComponent(msg)}`;
    window.open(mailto, '_blank', 'noopener,noreferrer');
    ctx.toast('Opening email client with pre-filled dispatch');
  });

  container.querySelector('#dispWhatsApp').addEventListener('click', () => {
    const { name, topic, msg } = buildMsg();
    const text = `Hi Yasin! I'm ${name} (${topic}). ${msg}`;
    const wa = `https://wa.me/923002303760?text=${encodeURIComponent(text)}`;
    window.open(wa, '_blank', 'noopener,noreferrer');
    ctx.toast('Opening WhatsApp chat');
  });

  // ── Private Admin Inbox (Authenticated via HttpOnly Cookie) ──
  const inboxBtn = container.querySelector('#commsInboxBtn');
  const inboxPanel = container.querySelector('#commsInboxPanel');
  const inboxList = container.querySelector('#commsInboxList');
  const inboxRefresh = container.querySelector('#commsInboxRefresh');
  const inboxLock = container.querySelector('#commsInboxLock');
  const inboxClose = container.querySelector('#commsInboxClose');

  const syncInboxBtn = () => {
    const unlocked = Boolean(window.__yaAdmin?.authenticated);
    inboxBtn.textContent = unlocked ? '🔓 Admin Inbox' : '🔒 Admin Inbox';
    inboxBtn.classList.toggle('unlocked', unlocked);
  };
  syncInboxBtn();
  window.addEventListener('ya:admin-change', (e) => {
    syncInboxBtn();
    if (!e.detail?.authenticated && inboxPanel.style.display !== 'none') {
      inboxPanel.style.display = 'none';
    }
  });

  const renderInboxMessages = (messages = []) => {
    if (!messages.length) {
      inboxList.innerHTML = '<div class="soc-empty-sub" style="padding:10px 4px;text-align:center;">Inbox is empty. Direct messages saved to Neon Postgres will appear here.</div>';
      return;
    }
    inboxList.innerHTML = messages.map((m) => {
      const when = m.createdAt ? new Date(m.createdAt).toLocaleString() : '—';
      return `
        <article class="comms-msg-card" data-msg-id="${Number(m.id)}">
          <div class="comms-msg-head">
            <div class="comms-msg-meta">
              <span class="chip cyan">${escapeHtml(m.receiptId)}</span>
              <strong>${escapeHtml(m.topic)}</strong>
              <span class="comms-msg-from">${escapeHtml(m.name)}${m.email ? ` &lt;${escapeHtml(m.email)}&gt;` : ''}</span>
            </div>
            <button type="button" class="ins-inline-btn danger" data-del-msg="${Number(m.id)}">Delete</button>
          </div>
          <div class="comms-msg-body">${escapeHtml(m.message)}</div>
          <div class="comms-msg-foot tabular">${escapeHtml(when)} · IP ${escapeHtml(m.ip)}</div>
        </article>
      `;
    }).join('');
  };

  const loadInboxMessages = async (allowPrompt = true) => {
    inboxList.innerHTML = '<div class="soc-empty-sub" style="padding:10px 4px;">Loading private messages...</div>';
    try {
      const r = await fetch('/api/admin?messages=1', { cache: 'no-store' });
      if (r.status === 401) {
        if (!allowPrompt || !window.__yaAdmin) {
          inboxPanel.style.display = 'none';
          return false;
        }
        const unlocked = await window.__yaAdmin.promptLogin('Unlock private Neon Postgres message inbox.');
        if (!unlocked) {
          inboxPanel.style.display = 'none';
          return false;
        }
        return loadInboxMessages(false);
      }
      const data = await r.json().catch(() => ({}));
      if (!r.ok || !data.ok) {
        inboxList.innerHTML = `<div class="crypto-status fail">${escapeHtml(data.error || 'Failed to load messages.')}</div>`;
        return false;
      }
      renderInboxMessages(data.messages || []);
      return true;
    } catch {
      inboxList.innerHTML = '<div class="crypto-status fail">Unable to reach /api/admin.</div>';
      return false;
    }
  };

  inboxBtn.addEventListener('click', async () => {
    ctx.sound.playClick();
    if (inboxPanel.style.display !== 'none') {
      inboxPanel.style.display = 'none';
      return;
    }
    inboxPanel.style.display = 'flex';
    await loadInboxMessages(true);
  });

  inboxRefresh.addEventListener('click', () => loadInboxMessages(true));
  inboxClose.addEventListener('click', () => { inboxPanel.style.display = 'none'; });
  inboxLock.addEventListener('click', async () => {
    await window.__yaAdmin?.logout();
    inboxPanel.style.display = 'none';
  });

  inboxList.addEventListener('click', async (e) => {
    const delBtn = e.target.closest('[data-del-msg]');
    if (!delBtn) return;
    const msgId = Number(delBtn.dataset.delMsg);
    delBtn.disabled = true;
    try {
      const r = await fetch('/api/admin', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'delete_message', id: msgId }),
      });
      if (r.status === 401) {
        const unlocked = await window.__yaAdmin?.promptLogin('Admin session expired. Re-authenticate to delete message.');
        if (unlocked) {
          await loadInboxMessages(false);
        }
        return;
      }
      const data = await r.json().catch(() => ({}));
      if (r.ok && data.ok) {
        ctx.toast(`Deleted message #${msgId}`);
        await loadInboxMessages(false);
      } else {
        ctx.toast(data.error || 'Failed to delete message', 'danger');
      }
    } catch {
      ctx.toast('Network error deleting message', 'danger');
    } finally {
      delBtn.disabled = false;
    }
  });
}
