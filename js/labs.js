/* ═══════════════════════════════════════════════════════════════
   YA//OS 3.0 — Interactive Engineering Labs
   1) Real Web Crypto AES-256-GCM Zero-Knowledge Vault Sandbox
   2) Cisco CIDR / Subnet & VLSM Calculator (+ CLI export)
   ═══════════════════════════════════════════════════════════════ */

function ipToInt(ip) {
  const parts = String(ip || '').trim().split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (let i = 0; i < 4; i++) {
    if (!/^\d+$/.test(parts[i])) return null;
    const oct = Number(parts[i]);
    if (oct < 0 || oct > 255) return null;
    num = ((num << 8) | oct) >>> 0;
  }
  return num >>> 0;
}

function intToIp(num) {
  const n = num >>> 0;
  return `${(n >>> 24) & 255}.${(n >>> 16) & 255}.${(n >>> 8) & 255}.${n & 255}`;
}

function intToBinaryOctets(num) {
  const n = num >>> 0;
  return [
    ((n >>> 24) & 255).toString(2).padStart(8, '0'),
    ((n >>> 16) & 255).toString(2).padStart(8, '0'),
    ((n >>> 8) & 255).toString(2).padStart(8, '0'),
    (n & 255).toString(2).padStart(8, '0'),
  ].join('.');
}

function classifyIp(ipInt) {
  const a = (ipInt >>> 24) & 255;
  const b = (ipInt >>> 16) & 255;
  let cls = 'Class E (Experimental)';
  if (a <= 127) cls = 'Class A';
  else if (a <= 191) cls = 'Class B';
  else if (a <= 223) cls = 'Class C';
  else if (a <= 239) cls = 'Class D (Multicast)';

  let scope = 'Public Routable';
  if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) {
    scope = 'RFC1918 Private';
  } else if (a === 127) {
    scope = 'Loopback';
  } else if (a === 169 && b === 254) {
    scope = 'Link-Local (APIPA)';
  }
  return `${cls} · ${scope}`;
}

export function calculateSubnet(cidrStr, splitCount = 4) {
  const cleaned = String(cidrStr || '').trim();
  const match = cleaned.match(/^([0-9.]+)\s*\/\s*(\d{1,2})$/);
  if (!match) return { ok: false, error: 'Use CIDR format, e.g. 10.24.10.0/26' };
  const ipInt = ipToInt(match[1]);
  const prefix = Number(match[2]);
  if (ipInt === null || prefix < 0 || prefix > 32) {
    return { ok: false, error: 'Invalid IPv4 address or prefix (/0–/32)' };
  }

  const maskInt = prefix === 0 ? 0 : ((0xffffffff << (32 - prefix)) >>> 0);
  const wildcardInt = (~maskInt) >>> 0;
  const networkInt = (ipInt & maskInt) >>> 0;
  const broadcastInt = (networkInt | wildcardInt) >>> 0;
  const totalAddrs = 2 ** (32 - prefix);

  let usableHosts = Math.max(0, totalAddrs - 2);
  let firstUsable = intToIp((networkInt + 1) >>> 0);
  let lastUsable = intToIp((broadcastInt - 1) >>> 0);
  if (prefix === 32) {
    usableHosts = 1;
    firstUsable = intToIp(networkInt);
    lastUsable = intToIp(networkInt);
  } else if (prefix === 31) {
    usableHosts = 2;
    firstUsable = intToIp(networkInt);
    lastUsable = intToIp(broadcastInt);
  }

  const extraBits = Math.ceil(Math.log2(Math.max(2, splitCount)));
  const childPrefix = prefix + extraBits;
  const vlsm = [];
  if (childPrefix <= 32) {
    const childSize = 2 ** (32 - childPrefix);
    const childMask = ((0xffffffff << (32 - childPrefix)) >>> 0);
    const childWildcard = (~childMask) >>> 0;
    const count = Math.min(8, splitCount);
    for (let i = 0; i < count; i++) {
      const start = (networkInt + i * childSize) >>> 0;
      const end = (start + childSize - 1) >>> 0;
      vlsm.push({
        index: i + 1,
        cidr: `${intToIp(start)}/${childPrefix}`,
        mask: intToIp(childMask),
        wildcard: intToIp(childWildcard),
        range: childPrefix >= 31
          ? `${intToIp(start)} – ${intToIp(end)}`
          : `${intToIp((start + 1) >>> 0)} – ${intToIp((end - 1) >>> 0)}`,
        hosts: childPrefix === 32 ? 1 : (childPrefix === 31 ? 2 : Math.max(0, childSize - 2)),
      });
    }
  }

  const binBits = intToBinaryOctets(maskInt);
  const ipBits = intToBinaryOctets(networkInt);

  return {
    ok: true,
    cidr: `${intToIp(networkInt)}/${prefix}`,
    inputIp: match[1],
    prefix,
    network: intToIp(networkInt),
    broadcast: intToIp(broadcastInt),
    subnetMask: intToIp(maskInt),
    wildcardMask: intToIp(wildcardInt),
    firstUsable,
    lastUsable,
    totalAddrs,
    usableHosts,
    classification: classifyIp(networkInt),
    binaryMask: binBits,
    binaryNetwork: ipBits,
    childPrefix,
    vlsm,
    iosSnippet: [
      `interface Vlan120`,
      ` description BANKING_SEGMENT_${intToIp(networkInt)}`,
      ` ip address ${firstUsable} ${intToIp(maskInt)}`,
      ` no shutdown`,
      `!`,
      `ip access-list extended ACL_SEG_IN`,
      ` permit ip ${intToIp(networkInt)} ${intToIp(wildcardInt)} any`,
      ` deny ip any any log`,
    ].join('\n'),
  };
}

// ── Base64 Helpers ──
function bytesToB64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function b64ToBytes(b64) {
  const bin = atob(String(b64 || '').trim());
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function deriveAesKey(passphrase, saltBytes) {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    'raw',
    enc.encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: saltBytes, iterations: 100000, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

function generateRandomKey() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*';
  const rand = crypto.getRandomValues(new Uint8Array(24));
  let out = '';
  for (let i = 0; i < rand.length; i++) out += chars[rand[i] % chars.length];
  return out;
}

const SUBNET_PRESETS = [
  { label: 'Core VLAN /26', cidr: '10.24.10.0/26' },
  { label: 'Branch /24', cidr: '192.168.40.0/24' },
  { label: 'DC Fabric /22', cidr: '172.16.8.0/22' },
  { label: 'P2P Link /30', cidr: '203.99.48.0/30' },
];

export function mountLabsApp(container, ctx) {
  let activeTab = 'crypto';
  let splitCount = 4;
  let lastCidr = '10.24.10.0/26';
  let lastBundle = null;

  container.innerHTML = `
    <div class="labs-root">
      <div class="labs-tabs">
        <div class="labs-tab-group">
          <button type="button" class="chip active" data-labs-tab="crypto">AES-256-GCM Crypto Sandbox</button>
          <button type="button" class="chip" data-labs-tab="subnet">Cisco CIDR &amp; VLSM Calculator</button>
        </div>
        <span class="labs-badge">WEB CRYPTO API · ZERO SERVER</span>
      </div>

      <!-- TAB 1: REAL AES-256-GCM CRYPTO SANDBOX -->
      <section class="labs-pane active" data-labs-pane="crypto">
        <div class="labs-grid">
          <div class="labs-card">
            <div class="labs-card-head">
              <span>01 // PLAINTEXT &amp; PASSPHRASE</span>
              <button type="button" class="chip cyan" id="labRandKeyBtn">Random Key</button>
            </div>
            <label class="labs-field-lbl">MASTER PASSPHRASE (PBKDF2-SHA256 · 100K ITERATIONS)</label>
            <input type="text" class="field-input labs-mono" id="labPassInput" value="KHI-CORE-ZeroKnowledge#2026" autocomplete="off" />

            <label class="labs-field-lbl">SECRET PAYLOAD</label>
            <textarea class="field-textarea labs-mono" id="labPlainInput" rows="4">{"vault":"MYnex-BankCore","hsrp_vip":"10.24.0.1","bgp_asn":45595,"status":"VERIFIED"}</textarea>

            <div class="labs-btn-row">
              <button type="button" class="action-btn primary" id="labEncryptBtn">Encrypt (AES-256-GCM)</button>
              <button type="button" class="action-btn" id="labDecryptBtn">Decrypt &amp; Verify</button>
              <button type="button" class="action-btn surge" id="labTamperBtn">Tamper 1 Byte</button>
            </div>

            <div class="crypto-status" id="labCryptoStatus">
              <span class="crypto-dot"></span>
              <span id="labCryptoStatusText">Ready — click Encrypt to derive a real 256-bit AES-GCM key locally.</span>
            </div>
          </div>

          <div class="labs-card">
            <div class="labs-card-head">
              <span>02 // ENCRYPTED BUNDLE &amp; AUTH TAG</span>
              <button type="button" class="chip" id="labCopyBundleBtn">Copy Payload</button>
            </div>
            <div class="labs-kv-grid">
              <div class="labs-kv"><span class="ins-k">ALGORITHM</span><span class="ins-v cyan">AES-256-GCM</span></div>
              <div class="labs-kv"><span class="ins-k">KDF / HASH</span><span class="ins-v">PBKDF2 · SHA-256</span></div>
              <div class="labs-kv"><span class="ins-k">SALT (128-BIT)</span><span class="ins-v labs-mono" id="labSaltOut">—</span></div>
              <div class="labs-kv"><span class="ins-k">IV (96-BIT)</span><span class="ins-v labs-mono" id="labIvOut">—</span></div>
              <div class="labs-kv"><span class="ins-k">AUTH TAG (128-BIT)</span><span class="ins-v emerald labs-mono" id="labTagOut">—</span></div>
              <div class="labs-kv"><span class="ins-k">EXEC TIME</span><span class="ins-v amber tabular" id="labTimeOut">—</span></div>
            </div>

            <label class="labs-field-lbl">CIPHERTEXT + TAG (BASE64)</label>
            <textarea class="field-textarea labs-mono labs-cipher-box" id="labCipherOut" rows="3" readonly placeholder="Ciphertext will appear here..."></textarea>

            <label class="labs-field-lbl">DECRYPTED OUTPUT</label>
            <pre class="labs-pre" id="labDecryptOut">—</pre>
          </div>
        </div>
      </section>

      <!-- TAB 2: CISCO CIDR & VLSM CALCULATOR -->
      <section class="labs-pane" data-labs-pane="subnet">
        <div class="labs-subnet-bar">
          <input type="text" class="field-input labs-mono" id="labCidrInput" value="${lastCidr}" placeholder="e.g. 10.24.10.0/26" />
          <div class="labs-presets">
            ${SUBNET_PRESETS.map((p) => `<button type="button" class="chip" data-cidr-preset="${p.cidr}">${p.label}</button>`).join('')}
          </div>
          <div class="segmented" role="group" aria-label="VLSM split count">
            <button type="button" class="seg-btn" data-split="2">÷2</button>
            <button type="button" class="seg-btn active" data-split="4">÷4</button>
            <button type="button" class="seg-btn" data-split="8">÷8</button>
          </div>
        </div>

        <div id="labSubnetBody"></div>
      </section>
    </div>
  `;

  // Tabs
  container.querySelectorAll('[data-labs-tab]').forEach((btn) => {
    btn.addEventListener('click', () => {
      activeTab = btn.dataset.labsTab;
      container.querySelectorAll('[data-labs-tab]').forEach((b) => b.classList.toggle('active', b === btn));
      container.querySelectorAll('[data-labs-pane]').forEach((p) => p.classList.toggle('active', p.dataset.labsPane === activeTab));
      ctx.sound.playClick();
    });
  });

  // Crypto Sandbox controls
  const passInput = container.querySelector('#labPassInput');
  const plainInput = container.querySelector('#labPlainInput');
  const cipherOut = container.querySelector('#labCipherOut');
  const decryptOut = container.querySelector('#labDecryptOut');
  const saltOut = container.querySelector('#labSaltOut');
  const ivOut = container.querySelector('#labIvOut');
  const tagOut = container.querySelector('#labTagOut');
  const timeOut = container.querySelector('#labTimeOut');
  const statusEl = container.querySelector('#labCryptoStatus');
  const statusText = container.querySelector('#labCryptoStatusText');

  const setStatus = (state, msg) => {
    statusEl.className = `crypto-status ${state}`;
    statusText.textContent = msg;
  };

  container.querySelector('#labRandKeyBtn').addEventListener('click', () => {
    passInput.value = generateRandomKey();
    ctx.sound.playClick();
    ctx.toast('Generated 24-char cryptographically random key');
  });

  container.querySelector('#labEncryptBtn').addEventListener('click', async () => {
    if (!window.crypto?.subtle) {
      setStatus('fail', 'Web Crypto API unavailable (requires HTTPS or localhost).');
      return;
    }
    const pass = passInput.value;
    const text = plainInput.value;
    if (!pass) {
      setStatus('fail', 'Enter a master passphrase before encrypting.');
      return;
    }
    const t0 = performance.now();
    try {
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const key = await deriveAesKey(pass, salt);
      const cipherBuf = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv, tagLength: 128 },
        key,
        new TextEncoder().encode(text)
      );
      const combined = new Uint8Array(cipherBuf);
      const tagBytes = combined.slice(Math.max(0, combined.length - 16));
      const ms = (performance.now() - t0).toFixed(2);

      lastBundle = {
        alg: 'AES-256-GCM',
        kdf: 'PBKDF2-SHA256-100000',
        salt: bytesToB64(salt),
        iv: bytesToB64(iv),
        ciphertext: bytesToB64(combined),
      };

      saltOut.textContent = lastBundle.salt.slice(0, 18) + '…';
      ivOut.textContent = lastBundle.iv;
      tagOut.textContent = bytesToB64(tagBytes).slice(0, 18) + '…';
      timeOut.textContent = `${ms} ms`;
      cipherOut.value = lastBundle.ciphertext;
      decryptOut.textContent = 'Encrypted. Click "Decrypt & Verify" or "Tamper 1 Byte".';
      setStatus('ok', `Encrypted locally with AES-256-GCM in ${ms} ms (128-bit auth tag generated).`);
      ctx.sound.playClick();
    } catch (err) {
      setStatus('fail', `Encryption failed: ${err.message}`);
    }
  });

  container.querySelector('#labDecryptBtn').addEventListener('click', async () => {
    if (!lastBundle) {
      setStatus('fail', 'Encrypt a payload first.');
      return;
    }
    const t0 = performance.now();
    try {
      const salt = b64ToBytes(lastBundle.salt);
      const iv = b64ToBytes(lastBundle.iv);
      const cipher = b64ToBytes(cipherOut.value || lastBundle.ciphertext);
      const key = await deriveAesKey(passInput.value, salt);
      const plainBuf = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv, tagLength: 128 },
        key,
        cipher
      );
      const decoded = new TextDecoder().decode(plainBuf);
      const ms = (performance.now() - t0).toFixed(2);
      timeOut.textContent = `${ms} ms`;
      decryptOut.textContent = decoded;
      setStatus('ok', `VERIFIED INTACT — GCM 128-bit auth tag matched in ${ms} ms.`);
      ctx.sound.playWindowSnap();
    } catch {
      const ms = (performance.now() - t0).toFixed(2);
      timeOut.textContent = `${ms} ms`;
      decryptOut.textContent = 'AUTHENTICATION FAILED — Payload rejected by AES-256-GCM integrity tag.';
      setStatus('fail', 'TAMPER DETECTED / WRONG KEY — Web Crypto rejected the ciphertext.');
      ctx.sound.playSurgeAlert();
    }
  });

  container.querySelector('#labTamperBtn').addEventListener('click', () => {
    if (!lastBundle || !cipherOut.value) {
      setStatus('fail', 'Encrypt a payload first to demonstrate tamper detection.');
      return;
    }
    try {
      const bytes = b64ToBytes(cipherOut.value);
      const idx = Math.floor(bytes.length / 2);
      bytes[idx] ^= 0x01;
      const flipped = bytesToB64(bytes);
      cipherOut.value = flipped;
      lastBundle.ciphertext = flipped;
      setStatus('warn', `Flipped 1 bit at byte[${idx}]. Now click "Decrypt & Verify" to prove GCM catches it.`);
      ctx.sound.playClick();
    } catch {
      setStatus('fail', 'Could not tamper ciphertext.');
    }
  });

  container.querySelector('#labCopyBundleBtn').addEventListener('click', () => {
    if (!lastBundle) {
      ctx.toast('Encrypt a payload first');
      return;
    }
    ctx.copyText(JSON.stringify(lastBundle, null, 2), 'Copied AES-256-GCM JSON bundle');
  });

  // Subnet & VLSM Calculator
  const cidrInput = container.querySelector('#labCidrInput');
  const subnetBody = container.querySelector('#labSubnetBody');

  const renderSubnet = () => {
    lastCidr = cidrInput.value;
    const res = calculateSubnet(lastCidr, splitCount);
    if (!res.ok) {
      subnetBody.innerHTML = `<div class="crypto-status fail">${res.error}</div>`;
      return;
    }

    const rawBits = res.binaryMask.replace(/\./g, '');
    const binHtml = rawBits.split('').map((b, i) => {
      const cls = i < res.prefix ? 'net' : 'host';
      const sep = i > 0 && i % 8 === 0 ? '<span class="bit-dot">.</span>' : '';
      return `${sep}<span class="bit ${cls}">${b}</span>`;
    }).join('');

    subnetBody.innerHTML = `
      <div class="subnet-grid">
        <div class="soc-kpi"><div class="soc-kpi-lbl">NETWORK / CIDR</div><div class="soc-kpi-val cyan tabular">${res.cidr}</div></div>
        <div class="soc-kpi"><div class="soc-kpi-lbl">BROADCAST</div><div class="soc-kpi-val amber tabular">${res.broadcast}</div></div>
        <div class="soc-kpi"><div class="soc-kpi-lbl">SUBNET MASK</div><div class="soc-kpi-val tabular">${res.subnetMask}</div></div>
        <div class="soc-kpi"><div class="soc-kpi-lbl">CISCO WILDCARD</div><div class="soc-kpi-val emerald tabular">${res.wildcardMask}</div></div>
        <div class="soc-kpi"><div class="soc-kpi-lbl">USABLE RANGE</div><div class="soc-kpi-val tabular" style="font-size:12px;">${res.firstUsable} – ${res.lastUsable}</div></div>
        <div class="soc-kpi"><div class="soc-kpi-lbl">USABLE HOSTS</div><div class="soc-kpi-val cyan tabular">${res.usableHosts.toLocaleString()} <small style="font-size:10px;color:var(--text-3)">(${res.classification})</small></div></div>
      </div>

      <div class="labs-card" style="margin-top:8px;">
        <div class="labs-card-head">
          <span>32-BIT BINARY MASK (<b style="color:var(--cyan)">${res.prefix} NET</b> · <b style="color:var(--amber)">${32 - res.prefix} HOST</b>)</span>
        </div>
        <div class="binary-bits">${binHtml}</div>
      </div>

      <div class="labs-split-bottom">
        <div class="labs-card">
          <div class="labs-card-head">
            <span>VLSM SUBNET SPLITTER (÷${splitCount} → /${res.childPrefix <= 32 ? res.childPrefix : 'N/A'})</span>
          </div>
          ${res.vlsm.length
            ? `<div class="vlsm-scroll"><table class="vlsm-table">
                <thead><tr><th>#</th><th>SUBNET</th><th>USABLE RANGE</th><th>WILDCARD</th><th>HOSTS</th></tr></thead>
                <tbody>
                  ${res.vlsm.map((s) => `
                    <tr>
                      <td class="tabular">${s.index}</td>
                      <td class="cyan tabular">${s.cidr}</td>
                      <td class="tabular">${s.range}</td>
                      <td class="emerald tabular">${s.wildcard}</td>
                      <td class="tabular">${s.hosts}</td>
                    </tr>
                  `).join('')}
                </tbody>
              </table></div>`
            : `<div class="soc-empty-sub">Cannot split /${res.prefix} further into ${splitCount} subnets.</div>`}
        </div>

        <div class="labs-card">
          <div class="labs-card-head">
            <span>CISCO IOS CONFIG</span>
            <button type="button" class="chip cyan" id="labCopyIosBtn">Copy IOS</button>
          </div>
          <pre class="labs-pre">${res.iosSnippet}</pre>
        </div>
      </div>
    `;

    subnetBody.querySelector('#labCopyIosBtn')?.addEventListener('click', () => {
      ctx.copyText(res.iosSnippet, 'Copied Cisco IOS subnet & ACL config');
    });
  };

  cidrInput.addEventListener('input', renderSubnet);
  container.querySelectorAll('[data-cidr-preset]').forEach((btn) => {
    btn.addEventListener('click', () => {
      cidrInput.value = btn.dataset.cidrPreset;
      ctx.sound.playClick();
      renderSubnet();
    });
  });
  container.querySelectorAll('[data-split]').forEach((btn) => {
    btn.addEventListener('click', () => {
      splitCount = Number(btn.dataset.split);
      container.querySelectorAll('[data-split]').forEach((b) => b.classList.toggle('active', b === btn));
      ctx.sound.playClick();
      renderSubnet();
    });
  });

  renderSubnet();
}
