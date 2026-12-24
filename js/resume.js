/* ═══════════════════════════════════════════════════════════════
   YA//OS 3.0 — One-Click Print-Ready ATS Resume / CV Exporter
   Generates clean single-page PDF layout from canonical data.js
   ═══════════════════════════════════════════════════════════════ */

import { PROFILE, EXPERIENCE, SKILL_GROUPS, PROJECTS } from './data.js';

function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function exportResumePdf({ toast, sound } = {}) {
  sound?.playClick?.();

  const featured = PROJECTS.filter((p) => p.featured).slice(0, 6);
  const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>${esc(PROFILE.name)} — Resume / CV</title>
<style>
  @page { size: A4; margin: 12mm 14mm; }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
    color: #0f172a;
    background: #fff;
    font-size: 9.5pt;
    line-height: 1.4;
  }
  header {
    border-bottom: 2px solid #0284c7;
    padding-bottom: 8px;
    margin-bottom: 10px;
    display: flex;
    justify-content: space-between;
    align-items: flex-end;
    gap: 16px;
  }
  h1 { font-size: 20pt; letter-spacing: -0.02em; color: #0b1324; }
  .subtitle { color: #0284c7; font-weight: 600; font-size: 10pt; margin-top: 2px; }
  .contact { text-align: right; font-size: 8.5pt; color: #334155; line-height: 1.45; }
  .metrics {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 8px;
    margin-bottom: 10px;
  }
  .metric {
    border: 1px solid #cbd5e1;
    border-radius: 5px;
    padding: 5px 8px;
    background: #f8fafc;
  }
  .metric b { display: block; font-size: 12pt; color: #0284c7; }
  .metric span { font-size: 7pt; color: #475569; letter-spacing: 0.05em; }
  section { margin-bottom: 10px; }
  h2 {
    font-size: 9pt;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    color: #0284c7;
    border-bottom: 1px solid #e2e8f0;
    padding-bottom: 2px;
    margin-bottom: 6px;
  }
  p.summary { color: #1e293b; font-size: 9pt; margin-bottom: 4px; }
  .exp-item { margin-bottom: 7px; }
  .exp-head { display: flex; justify-content: space-between; font-weight: 700; font-size: 9.5pt; }
  .exp-company { color: #0369a1; font-weight: 600; }
  .exp-period { color: #475569; font-weight: 500; font-size: 8.5pt; }
  ul { margin-left: 16px; margin-top: 2px; }
  li { margin-bottom: 1.5px; color: #1e293b; }
  .skills-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 6px 14px; }
  .skill-group b { display: block; font-size: 8.8pt; color: #0b1324; }
  .skill-group span { font-size: 8.2pt; color: #334155; }
  .proj-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 5px 14px; }
  .proj-item b { font-size: 8.8pt; color: #0b1324; }
  .proj-item .url { font-size: 7.5pt; color: #0284c7; }
  .proj-item p { font-size: 8pt; color: #334155; }
  footer { margin-top: 8px; font-size: 7.5pt; color: #64748b; text-align: center; border-top: 1px solid #e2e8f0; padding-top: 4px; }
</style>
</head>
<body>
  <header>
    <div>
      <h1>${esc(PROFILE.name)}</h1>
      <div class="subtitle">${esc(PROFILE.roles[0])} · ${esc(PROFILE.education)}</div>
    </div>
    <div class="contact">
      <div>${esc(PROFILE.location)}</div>
      <div>${esc(PROFILE.contact.email)} · ${esc(PROFILE.contact.phone)}</div>
      <div>${esc(PROFILE.contact.linkedinLabel)}</div>
      <div>${esc(PROFILE.contact.githubLabel)}</div>
    </div>
  </header>

  <div class="metrics">
    ${PROFILE.metrics.map((m) => `<div class="metric"><b>${esc(m.value)}</b><span>${esc(m.label)}</span></div>`).join('')}
  </div>

  <section>
    <h2>Professional Summary</h2>
    ${PROFILE.bio.map((p) => `<p class="summary">${esc(p)}</p>`).join('')}
  </section>

  <section>
    <h2>Experience</h2>
    ${EXPERIENCE.map((e) => `
      <div class="exp-item">
        <div class="exp-head">
          <span>${esc(e.role)} — <span class="exp-company">${esc(e.company)}${e.via ? ` (via ${esc(e.via)})` : ''}</span></span>
          <span class="exp-period">${esc(e.period)}</span>
        </div>
        <ul>${e.points.map((pt) => `<li>${esc(pt)}</li>`).join('')}</ul>
      </div>
    `).join('')}
  </section>

  <section>
    <h2>Technical Capabilities</h2>
    <div class="skills-grid">
      ${SKILL_GROUPS.map((g) => `
        <div class="skill-group">
          <b>${esc(g.title)} (${esc(g.code)})</b>
          <span>${g.items.map((i) => esc(i.name)).join(' · ')}</span>
        </div>
      `).join('')}
    </div>
  </section>

  <section>
    <h2>Selected Shipped Systems</h2>
    <div class="proj-grid">
      ${featured.map((p) => `
        <div class="proj-item">
          <b>${esc(p.title)}</b> <span class="url">${esc(p.url.replace(/^https?:\/\//, ''))}</span>
          <p>${esc(p.badge)} — ${esc(p.desc.slice(0, 110))}${p.desc.length > 110 ? '…' : ''}</p>
        </div>
      `).join('')}
    </div>
  </section>

  <footer>Generated from YA//OS 3.0 Portfolio · ${esc(PROFILE.contact.portfolio)}</footer>
</body>
</html>`;

  const iframe = document.createElement('iframe');
  iframe.setAttribute('aria-hidden', 'true');
  iframe.style.position = 'fixed';
  iframe.style.right = '0';
  iframe.style.bottom = '0';
  iframe.style.width = '0';
  iframe.style.height = '0';
  iframe.style.border = '0';
  document.body.appendChild(iframe);

  const win = iframe.contentWindow;
  if (!win) {
    iframe.remove();
    toast?.('Unable to open print frame', 'danger');
    return;
  }

  win.document.open();
  win.document.write(html);
  win.document.close();

  const cleanup = () => {
    setTimeout(() => iframe.remove(), 1000);
  };

  setTimeout(() => {
    try {
      win.focus();
      win.onafterprint = cleanup;
      win.print();
      toast?.('Print-ready CV prepared — select "Save as PDF"');
    } catch {
      toast?.('Print dialog blocked by browser', 'danger');
      cleanup();
    }
    setTimeout(cleanup, 15000);
  }, 180);
}
