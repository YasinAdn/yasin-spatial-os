/* ═══════════════════════════════════════════════════════════════
   YA//OS 3.0 — Interactive Engineering Labs (4 Client-Side Tools)
   1) Real Web Crypto AES-256-GCM Zero-Knowledge Vault Sandbox
   2) Strong CSPRNG Password & Passphrase Maker (Entropy + Batch)
   3) HashLab — Text-to-Hash (Hashcat -m Format + Live Matcher)
   4) Cisco CIDR / Subnet & VLSM Calculator (+ CLI export)
   ═══════════════════════════════════════════════════════════════ */

function escapeLabHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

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

// ── Shared Encoding & Helper Utilities ──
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

function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

function wordToHexLE(w) {
  let s = '';
  for (let i = 0; i < 4; i++) {
    s += ((w >>> (i * 8)) & 0xff).toString(16).padStart(2, '0');
  }
  return s;
}

function rotl(x, n) {
  return ((x << n) | (x >>> (32 - n))) >>> 0;
}

function escapeHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

// ── Pure-JS RFC 1321 MD5 (Hashcat -m 0) ──
const MD5_S = [
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
  5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];
const MD5_K = Array.from({ length: 64 }, (_, i) =>
  Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000) >>> 0
);

export function md5Hex(str) {
  const input = new TextEncoder().encode(String(str ?? ''));
  const bitLen = input.length * 8;
  const paddedLen = Math.ceil((input.length + 9) / 64) * 64;
  const buf = new Uint8Array(paddedLen);
  buf.set(input);
  buf[input.length] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(paddedLen - 8, bitLen >>> 0, true);
  view.setUint32(paddedLen - 4, Math.floor(bitLen / 0x100000000) >>> 0, true);

  let a0 = 0x67452301;
  let b0 = 0xefcdab89;
  let c0 = 0x98badcfe;
  let d0 = 0x10325476;

  for (let offset = 0; offset < paddedLen; offset += 64) {
    const M = new Uint32Array(16);
    for (let i = 0; i < 16; i++) M[i] = view.getUint32(offset + i * 4, true);

    let A = a0;
    let B = b0;
    let C = c0;
    let D = d0;

    for (let i = 0; i < 64; i++) {
      let F;
      let g;
      if (i < 16) {
        F = (B & C) | ((~B) & D);
        g = i;
      } else if (i < 32) {
        F = (D & B) | ((~D) & C);
        g = (5 * i + 1) % 16;
      } else if (i < 48) {
        F = B ^ C ^ D;
        g = (3 * i + 5) % 16;
      } else {
        F = C ^ (B | (~D));
        g = (7 * i) % 16;
      }
      F = (F + A + MD5_K[i] + M[g]) >>> 0;
      A = D;
      D = C;
      C = B;
      B = (B + rotl(F, MD5_S[i])) >>> 0;
    }

    a0 = (a0 + A) >>> 0;
    b0 = (b0 + B) >>> 0;
    c0 = (c0 + C) >>> 0;
    d0 = (d0 + D) >>> 0;
  }

  return wordToHexLE(a0) + wordToHexLE(b0) + wordToHexLE(c0) + wordToHexLE(d0);
}

// ── Pure-JS RFC 1320 MD4 over UTF-16LE (Windows NTLM / Hashcat -m 1000) ──
export function ntlmHex(str) {
  const s = String(str ?? '');
  const input = new Uint8Array(s.length * 2);
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    input[i * 2] = code & 0xff;
    input[i * 2 + 1] = (code >>> 8) & 0xff;
  }

  const bitLen = input.length * 8;
  const paddedLen = Math.ceil((input.length + 9) / 64) * 64;
  const buf = new Uint8Array(paddedLen);
  buf.set(input);
  buf[input.length] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(paddedLen - 8, bitLen >>> 0, true);
  view.setUint32(paddedLen - 4, Math.floor(bitLen / 0x100000000) >>> 0, true);

  let a0 = 0x67452301;
  let b0 = 0xefcdab89;
  let c0 = 0x98badcfe;
  let d0 = 0x10325476;

  const r1s = [3, 7, 11, 19];
  const r2s = [3, 5, 9, 13];
  const r3idx = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
  const r3s = [3, 9, 11, 15];

  for (let offset = 0; offset < paddedLen; offset += 64) {
    const X = new Uint32Array(16);
    for (let i = 0; i < 16; i++) X[i] = view.getUint32(offset + i * 4, true);

    let A = a0;
    let B = b0;
    let C = c0;
    let D = d0;

    // Round 1
    for (let i = 0; i < 16; i++) {
      const f = (B & C) | ((~B) & D);
      const t = rotl((A + f + X[i]) >>> 0, r1s[i & 3]);
      A = D; D = C; C = B; B = t;
    }
    // Round 2
    for (let i = 0; i < 16; i++) {
      const k = ((i & 3) * 4) + (i >>> 2);
      const g = (B & C) | (B & D) | (C & D);
      const t = rotl((A + g + X[k] + 0x5a827999) >>> 0, r2s[i & 3]);
      A = D; D = C; C = B; B = t;
    }
    // Round 3
    for (let i = 0; i < 16; i++) {
      const h = B ^ C ^ D;
      const t = rotl((A + h + X[r3idx[i]] + 0x6ed9eba1) >>> 0, r3s[i & 3]);
      A = D; D = C; C = B; B = t;
    }

    a0 = (a0 + A) >>> 0;
    b0 = (b0 + B) >>> 0;
    c0 = (c0 + C) >>> 0;
    d0 = (d0 + D) >>> 0;
  }

  return wordToHexLE(a0) + wordToHexLE(b0) + wordToHexLE(c0) + wordToHexLE(d0);
}

// ── CSPRNG Unbiased Random & Strong Password Maker ──
const DICEWARE_WORDS = [
  'cipher', 'kernel', 'packet', 'vector', 'shield', 'router', 'subnet', 'beacon',
  'tunnel', 'socket', 'matrix', 'vortex', 'citadel', 'warden', 'bridge', 'switch',
  'quorum', 'entropy', 'ledger', 'vertex', 'plasma', 'cobalt', 'quartz', 'obsidian',
  'carbon', 'titan', 'nexus', 'prism', 'pulsar', 'falcon', 'onyx', 'zenith',
  'anchor', 'bastion', 'castle', 'copper', 'crimson', 'dagger', 'delta', 'dragon',
  'ember', 'enigma', 'griffin', 'fathom', 'forge', 'frost', 'galaxy', 'garlic',
  'glacier', 'granite', 'harbor', 'hawk', 'helix', 'horizon', 'hunter', 'ignite',
  'iron', 'island', 'ivory', 'jacket', 'jasper', 'jigsaw', 'jungle', 'keeper',
  'kinetic', 'knight', 'kraken', 'lantern', 'laser', 'lazarus', 'legend', 'lumen',
  'magnet', 'mantis', 'marble', 'merlin', 'meteor', 'mirror', 'monolith', 'nebula',
  'needle', 'nickel', 'nomad', 'nova', 'nylon', 'oracle', 'orbit', 'osprey',
  'oxygen', 'paladin', 'panther', 'paradox', 'patrol', 'pebble', 'phoenix', 'photon',
  'pilot', 'pioneer', 'planet', 'portal', 'proton', 'python', 'quantum', 'radar',
  'ranger', 'raptor', 'raven', 'reactor', 'relic', 'ridge', 'ripple', 'rocket',
  'sabre', 'safari', 'saturn', 'scalar', 'scepter', 'sector', 'sensor', 'shadow',
  'signal', 'silver', 'siren', 'solar', 'sparrow', 'spectre', 'sphinx', 'spire',
].slice(0, 128);

function randBelow(max) {
  if (max <= 1) return 0;
  const limit = Math.floor(0x100000000 / max) * max;
  const arr = new Uint32Array(1);
  let v;
  do {
    crypto.getRandomValues(arr);
    v = arr[0];
  } while (v >= limit);
  return v % max;
}

function formatCrackTime(entropyBits) {
  // Benchmark: 100 GH/s offline cracking rig (1e11 hashes/sec)
  const avgSec = (2 ** Math.max(0, entropyBits - 1)) / 1e11;
  if (avgSec < 0.001) return '< 1 ms';
  if (avgSec < 1) return `${Math.round(avgSec * 1000)} ms`;
  if (avgSec < 60) return `${avgSec.toFixed(1)} sec`;
  const min = avgSec / 60;
  if (min < 60) return `${min.toFixed(1)} min`;
  const hrs = min / 60;
  if (hrs < 24) return `${hrs.toFixed(1)} hrs`;
  const days = hrs / 24;
  if (days < 365) return `${days.toFixed(1)} days`;
  const yrs = days / 365.25;
  if (yrs < 1e3) return `${yrs.toFixed(1)} yrs`;
  if (yrs < 1e6) return `${(yrs / 1e3).toFixed(1)}K yrs`;
  if (yrs < 1e9) return `${(yrs / 1e6).toFixed(1)}M yrs`;
  if (yrs < 1e12) return `${(yrs / 1e9).toFixed(1)}B yrs`;
  if (yrs < 1e18) return `${(yrs / 1e12).toFixed(1)}T yrs`;
  return '10¹⁸+ yrs';
}

function rateEntropy(bits) {
  if (bits < 50) return { tier: 'WEAK', cls: 'crimson', pct: Math.max(12, Math.round((bits / 128) * 100)) };
  if (bits < 75) return { tier: 'MODERATE', cls: 'amber', pct: Math.round((bits / 128) * 100) };
  if (bits < 110) return { tier: 'STRONG', cls: 'cyan', pct: Math.min(95, Math.round((bits / 128) * 100)) };
  return { tier: 'QUANTUM-HARD', cls: 'emerald', pct: 100 };
}

export function generateStrongPassword({
  mode = 'random',
  length = 24,
  upper = true,
  lower = true,
  digits = true,
  symbols = true,
  noAmbiguous = false,
  words = 5,
  separator = '-',
  titleCase = true,
  includeNumber = true,
} = {}) {
  if (mode === 'phrase') {
    const wc = Math.max(4, Math.min(8, Number(words) || 5));
    const chosen = [];
    for (let i = 0; i < wc; i++) {
      let w = DICEWARE_WORDS[randBelow(DICEWARE_WORDS.length)];
      if (titleCase) w = w.charAt(0).toUpperCase() + w.slice(1);
      chosen.push(w);
    }
    const suffix = includeNumber ? String(randBelow(900) + 100) : '';
    const sep = String(separator ?? '-').slice(0, 2);
    const password = suffix ? `${chosen.join(sep)}${sep}${suffix}` : chosen.join(sep);
    const entropy = Number((wc * Math.log2(DICEWARE_WORDS.length) + (includeNumber ? Math.log2(900) : 0)).toFixed(1));
    const rating = rateEntropy(entropy);
    return { password, entropy, crackTime: formatCrackTime(entropy), ...rating };
  }

  let pUpper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  let pLower = 'abcdefghijklmnopqrstuvwxyz';
  let pDigit = '0123456789';
  const pSym = '!@#$%^&*()-_=+[]{}:;,.?';
  if (noAmbiguous) {
    pUpper = pUpper.replace(/[IO]/g, '');
    pLower = pLower.replace(/[lo]/g, '');
    pDigit = pDigit.replace(/[01]/g, '');
  }

  const pools = [];
  if (upper) pools.push(pUpper);
  if (lower) pools.push(pLower);
  if (digits) pools.push(pDigit);
  if (symbols) pools.push(pSym);
  if (!pools.length) pools.push(pLower, pDigit);

  const combined = pools.join('');
  const len = Math.max(8, Math.min(64, Number(length) || 24));
  const chars = [];

  // Guarantee at least one character from each enabled pool
  pools.forEach((pool) => {
    if (chars.length < len) chars.push(pool[randBelow(pool.length)]);
  });
  while (chars.length < len) {
    chars.push(combined[randBelow(combined.length)]);
  }
  // CSPRNG Fisher-Yates shuffle
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randBelow(i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }

  const password = chars.join('');
  const entropy = Number((len * Math.log2(combined.length)).toFixed(1));
  const rating = rateEntropy(entropy);
  return { password, entropy, crackTime: formatCrackTime(entropy), ...rating };
}

// ── HashLab: Hashcat-Style Text-to-Hash Suite ──
export async function computeHashSuite(text, saltKey = '') {
  const input = String(text ?? '');
  const saltStr = String(saltKey || 'ya-os-salt');
  const enc = new TextEncoder();
  const data = enc.encode(input);
  const saltBytes = enc.encode(saltStr);

  const md5 = md5Hex(input);
  const ntlm = ntlmHex(input);

  const subtle = globalThis.crypto?.subtle;
  let sha1 = '(Web Crypto unavailable)';
  let sha256 = '(Web Crypto unavailable)';
  let sha384 = '(Web Crypto unavailable)';
  let sha512 = '(Web Crypto unavailable)';
  let hmacSha256 = '(Web Crypto unavailable)';
  let pbkdf2 = '(Web Crypto unavailable)';

  if (subtle) {
    const [b1, b256, b384, b512] = await Promise.all([
      subtle.digest('SHA-1', data),
      subtle.digest('SHA-256', data),
      subtle.digest('SHA-384', data),
      subtle.digest('SHA-512', data),
    ]);
    sha1 = bytesToHex(new Uint8Array(b1));
    sha256 = bytesToHex(new Uint8Array(b256));
    sha384 = bytesToHex(new Uint8Array(b384));
    sha512 = bytesToHex(new Uint8Array(b512));

    const hmacKey = await subtle.importKey(
      'raw',
      enc.encode(String(saltKey || 'ya-os-key')),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign']
    );
    const sig = await subtle.sign('HMAC', hmacKey, data);
    hmacSha256 = bytesToHex(new Uint8Array(sig));

    const pbkdfKey = await subtle.importKey('raw', data, 'PBKDF2', false, ['deriveBits']);
    const derived = await subtle.deriveBits(
      { name: 'PBKDF2', salt: saltBytes, iterations: 10000, hash: 'SHA-256' },
      pbkdfKey,
      256
    );
    pbkdf2 = `sha256:10000:${bytesToB64(saltBytes)}:${bytesToB64(new Uint8Array(derived))}`;
  }

  return [
    { id: 'md5', name: 'MD5', mode: '0', bits: 128, hash: md5, cli: `hashcat -m 0 -a 0 hash.txt wordlist.txt` },
    { id: 'ntlm', name: 'NTLM', mode: '1000', bits: 128, hash: ntlm, cli: `hashcat -m 1000 -a 0 ntlm.txt wordlist.txt` },
    { id: 'sha1', name: 'SHA-1', mode: '100', bits: 160, hash: sha1, cli: `hashcat -m 100 -a 0 hash.txt wordlist.txt` },
    { id: 'sha256', name: 'SHA-256', mode: '1400', bits: 256, hash: sha256, cli: `hashcat -m 1400 -a 0 hash.txt wordlist.txt` },
    { id: 'sha384', name: 'SHA-384', mode: '10800', bits: 384, hash: sha384, cli: `hashcat -m 10800 -a 0 hash.txt wordlist.txt` },
    { id: 'sha512', name: 'SHA-512', mode: '1700', bits: 512, hash: sha512, cli: `hashcat -m 1700 -a 0 hash.txt wordlist.txt` },
    { id: 'hmac256', name: 'HMAC-SHA256', mode: '1450', bits: 256, hash: hmacSha256, cli: `hashcat -m 1450 -a 0 hmac.txt wordlist.txt` },
    { id: 'pbkdf2', name: 'PBKDF2-SHA256', mode: '10900', bits: 256, hash: pbkdf2, cli: `hashcat -m 10900 -a 0 pbkdf2.txt wordlist.txt` },
  ];
}

export function identifyHash(rawHash) {
  const h = String(rawHash || '').trim();
  if (!h) return [];
  const matches = [];
  if (/^[a-fA-F0-9]{32}$/.test(h)) {
    matches.push({ name: 'MD5', mode: '0' }, { name: 'NTLM', mode: '1000' });
  } else if (/^[a-fA-F0-9]{40}$/.test(h)) {
    matches.push({ name: 'SHA-1', mode: '100' });
  } else if (/^[a-fA-F0-9]{64}$/.test(h)) {
    matches.push({ name: 'SHA-256', mode: '1400' }, { name: 'HMAC-SHA256', mode: '1450' });
  } else if (/^[a-fA-F0-9]{96}$/.test(h)) {
    matches.push({ name: 'SHA-384', mode: '10800' });
  } else if (/^[a-fA-F0-9]{128}$/.test(h)) {
    matches.push({ name: 'SHA-512', mode: '1700' });
  } else if (/^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/.test(h)) {
    matches.push({ name: 'bcrypt', mode: '3200' });
  } else if (/^sha256:\d+:[^:]+:[^:]+$/i.test(h)) {
    matches.push({ name: 'PBKDF2-SHA256', mode: '10900' });
  }
  return matches;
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

  // Password Maker state
  let pwState = {
    mode: 'random',
    length: 24,
    upper: true,
    lower: true,
    digits: true,
    symbols: true,
    noAmbiguous: false,
    words: 5,
    separator: '-',
    titleCase: true,
    includeNumber: true,
  };
  let currentPw = '';

  // HashLab state
  let hashUpper = false;
  let latestHashes = [];

  container.innerHTML = `
    <div class="labs-root">
      <div class="labs-tabs">
        <div class="labs-tab-group" id="labsTabGroup">
          <span class="labs-tab-slider" id="labsTabSlider" aria-hidden="true"></span>
          <button type="button" class="chip active" data-labs-tab="crypto">AES-256-GCM Vault</button>
          <button type="button" class="chip" data-labs-tab="password">Password Maker</button>
          <button type="button" class="chip" data-labs-tab="hash">HashLab (Hashcat)</button>
          <button type="button" class="chip" data-labs-tab="netcheck">Domain &amp; DNS Auditor</button>
          <button type="button" class="chip" data-labs-tab="ctf">Red-Team CTF</button>
          <button type="button" class="chip" data-labs-tab="subnet">CIDR &amp; VLSM</button>
        </div>
        <span class="labs-badge">100% CLIENT-SIDE · CSPRNG</span>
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

      <!-- TAB 2: STRONG PASSWORD MAKER -->
      <section class="labs-pane" data-labs-pane="password">
        <div class="labs-card">
          <div class="labs-card-head">
            <div class="segmented" role="group" aria-label="Password mode">
              <button type="button" class="seg-btn active" data-pw-mode="random">RANDOM CSPRNG</button>
              <button type="button" class="seg-btn" data-pw-mode="phrase">PASSPHRASE</button>
            </div>
            <div class="pw-presets">
              <button type="button" class="chip" data-pw-preset="bank">Banking 20</button>
              <button type="button" class="chip" data-pw-preset="vault">Vault 32</button>
              <button type="button" class="chip" data-pw-preset="wpa">WPA3 63</button>
              <button type="button" class="chip" data-pw-preset="phrase">5-Word Phrase</button>
            </div>
          </div>

          <div class="pw-hero-box">
            <code class="pw-output-text" id="labPwOutput">—</code>
            <div class="pw-hero-actions">
              <button type="button" class="action-btn primary" id="labPwCopyBtn">Copy</button>
              <button type="button" class="action-btn" id="labPwRegenBtn">Regenerate</button>
            </div>
          </div>

          <div class="pw-meter"><div class="pw-meter-fill" id="labPwMeterFill"></div></div>

          <div class="pw-kpi-row">
            <div class="soc-kpi"><div class="soc-kpi-lbl">ENTROPY</div><div class="soc-kpi-val cyan tabular" id="labPwEntropy">0 bits</div></div>
            <div class="soc-kpi"><div class="soc-kpi-lbl">STRENGTH TIER</div><div class="soc-kpi-val emerald" id="labPwTier">—</div></div>
            <div class="soc-kpi"><div class="soc-kpi-lbl">CRACK TIME @ 100 GH/S</div><div class="soc-kpi-val amber tabular" id="labPwCrack">—</div></div>
          </div>

          <div class="pw-controls-random" id="labPwRandomCtrls">
            <label class="pw-slider-row">
              <span>LENGTH: <b class="cyan tabular" id="labPwLenVal">24</b></span>
              <input type="range" min="8" max="64" value="24" id="labPwLenSlider" />
            </label>
            <div class="pw-toggles">
              <label class="pw-toggle-chip"><input type="checkbox" id="pwOptUpper" checked /><span>A–Z Uppercase</span></label>
              <label class="pw-toggle-chip"><input type="checkbox" id="pwOptLower" checked /><span>a–z Lowercase</span></label>
              <label class="pw-toggle-chip"><input type="checkbox" id="pwOptDigits" checked /><span>0–9 Digits</span></label>
              <label class="pw-toggle-chip"><input type="checkbox" id="pwOptSymbols" checked /><span>!@#$ Symbols</span></label>
              <label class="pw-toggle-chip"><input type="checkbox" id="pwOptNoAmb" /><span>No Ambiguous (0O1lI)</span></label>
            </div>
          </div>

          <div class="pw-controls-phrase" id="labPwPhraseCtrls" style="display:none;">
            <label class="pw-slider-row">
              <span>WORDS: <b class="cyan tabular" id="labPwWordsVal">5</b></span>
              <input type="range" min="4" max="8" value="5" id="labPwWordsSlider" />
            </label>
            <div class="pw-toggles">
              <label class="pw-toggle-chip"><span>Separator</span>
                <select id="pwOptSep" class="pw-sep-select">
                  <option value="-">-</option>
                  <option value=".">.</option>
                  <option value="_">_</option>
                  <option value="!">!</option>
                </select>
              </label>
              <label class="pw-toggle-chip"><input type="checkbox" id="pwOptTitle" checked /><span>Title Case</span></label>
              <label class="pw-toggle-chip"><input type="checkbox" id="pwOptNum" checked /><span>Add Number</span></label>
            </div>
          </div>

          <div class="labs-btn-row">
            <button type="button" class="chip cyan" id="labPwSendAes">Send to AES Vault →</button>
            <button type="button" class="chip emerald" id="labPwSendHash">Send to HashLab →</button>
          </div>
        </div>

        <div class="labs-card">
          <div class="labs-card-head">
            <span>BATCH GENERATED (5 STRONG CANDIDATES)</span>
            <button type="button" class="chip" id="labPwBatchBtn">Refresh Batch</button>
          </div>
          <div class="pw-batch-list" id="labPwBatchList"></div>
        </div>
      </section>

      <!-- TAB 3: HASHLAB // TEXT-TO-HASH (HASHCAT FORMAT) -->
      <section class="labs-pane" data-labs-pane="hash">
        <div class="labs-card">
          <div class="hash-controls">
            <div class="hash-field-wrap" style="flex:1.5;">
              <label class="labs-field-lbl">PLAINTEXT INPUT</label>
              <input type="text" class="field-input labs-mono" id="labHashInput" value="Yasin@KHI-CORE-01" placeholder="Enter text to hash..." autocomplete="off" />
            </div>
            <div class="hash-field-wrap" style="flex:1;">
              <label class="labs-field-lbl">SALT / HMAC KEY</label>
              <input type="text" class="field-input labs-mono" id="labHashSalt" value="khi-core-salt" placeholder="Optional salt or key..." autocomplete="off" />
            </div>
            <div class="hash-ctrl-btns">
              <button type="button" class="chip" id="labHashCaseBtn">UPPERCASE</button>
              <button type="button" class="chip cyan" id="labHashCopyAllBtn">Copy All</button>
            </div>
          </div>

          <div class="hash-table" id="labHashTable"></div>
        </div>

        <div class="labs-card">
          <div class="labs-card-head">
            <span>HASH IDENTIFIER &amp; LIVE MATCHER</span>
            <span class="ins-k">PASTE ANY HASH TO DETECT HASHCAT -M MODE</span>
          </div>
          <input type="text" class="field-input labs-mono" id="labHashVerifyInput" placeholder="Paste MD5, NTLM, SHA-1, SHA-256, SHA-384, SHA-512, bcrypt, or PBKDF2 hash..." autocomplete="off" />
          <div class="crypto-status" id="labHashVerifyOut">
            <span class="crypto-dot"></span>
            <span>Enter or paste a hash above to identify its algorithm &amp; verify against current plaintext.</span>
          </div>
        </div>
      </section>

      <!-- TAB 4: LIVE DOMAIN SECURITY & DNS AUDITOR -->
      <section class="labs-pane" data-labs-pane="netcheck">
        <div class="labs-card">
          <div class="net-bar">
            <input type="text" class="field-input labs-mono" id="labNetDomainInput" value="portfolioyasin.vercel.app" placeholder="Enter domain (e.g. cloudflare.com)" autocomplete="off" />
            <button type="button" class="action-btn primary" id="labNetRunBtn">Run Live Audit</button>
          </div>
          <div class="labs-presets" style="margin-top:2px;">
            <button type="button" class="chip" data-net-preset="portfolioyasin.vercel.app">portfolioyasin.vercel.app</button>
            <button type="button" class="chip" data-net-preset="cloudflare.com">cloudflare.com</button>
            <button type="button" class="chip" data-net-preset="github.com">github.com</button>
            <button type="button" class="chip" data-net-preset="neon.tech">neon.tech</button>
          </div>
        </div>

        <div id="labNetResults">
          <div class="crypto-status">
            <span class="crypto-dot"></span>
            <span>Enter any public domain and click "Run Live Audit" to check DNS, TLS certificate, SPF/DMARC, and HTTP Security Headers (results persisted to Neon Postgres).</span>
          </div>
        </div>

        <div class="labs-card" id="labNetRecentCard" style="display:none;">
          <div class="labs-card-head">
            <span>RECENT AUDITS (NEON POSTGRES)</span>
          </div>
          <div class="net-recent-bar" id="labNetRecentBar"></div>
        </div>
      </section>

      <!-- TAB 5: RED-TEAM CHALLENGE — OPERATION: KHI-VAULT -->
      <section class="labs-pane" data-labs-pane="ctf">
        <div class="labs-card ctf-brief-card">
          <div class="labs-card-head">
            <span>OPERATION: KHI-VAULT // STAGING AUDIT</span>
            <span class="chip amber">3 TASKS · LIVE TARGET</span>
          </div>
          <div class="soc-empty-sub" style="max-width:none;font-size:10.5px;">
            An internal staging backup for <b>KHI-VAULT-01</b> was referenced in an exposed crawler file. Enumerate the target, recover the staging operator PIN, and gain root shell access to retrieve <code>root_flag.txt</code>.
          </div>
        </div>

        <div class="labs-grid">
          <div class="labs-card ctf-stage-card">
            <div class="labs-card-head">
              <span>TASK 01 // RECON &amp; ENUMERATION</span>
              <span class="chip" id="ctfTask1Badge">PENDING</span>
            </div>
            <div class="labs-btn-row">
              <button type="button" class="action-btn primary" id="ctfReconBtn">Scan /robots.txt &amp; Staging</button>
              <button type="button" class="action-btn" id="ctfSendHashBtn" disabled>Verify MD5 in HashLab →</button>
            </div>
            <pre class="labs-pre ctf-recon-out" id="ctfReconOut">Click "Scan /robots.txt &amp; Staging" to enumerate live endpoints...</pre>
          </div>

          <div class="labs-card ctf-stage-card">
            <div class="labs-card-head">
              <span>TASK 02 // RECOVER OPERATOR PIN</span>
              <span class="chip" id="ctfTask2Badge">PENDING</span>
            </div>
            <label class="labs-field-lbl">ENCODED STAGING NOTE (BASE64)</label>
            <div class="net-bar">
              <input type="text" class="field-input labs-mono" id="ctfB64Input" placeholder="Paste base64 token from Task 01..." autocomplete="off" />
              <button type="button" class="action-btn" id="ctfDecodeBtn">Decode</button>
            </div>
            <div class="crypto-status" id="ctfTask2Status">
              <span class="crypto-dot"></span>
              <span>Decode the staging note to recover the operator PIN.</span>
            </div>

            <div class="labs-card-head" style="margin-top:6px;">
              <span>TASK 03 // VAULT AUTHENTICATION</span>
              <span class="chip" id="ctfTask3Badge">LOCKED</span>
            </div>
            <form id="ctfAuthForm" class="ctf-auth-form">
              <div class="dispatch-row-3">
                <input type="text" class="field-input labs-mono" id="ctfUserInput" placeholder="Username (e.g. netops_khi)" required autocomplete="off" />
                <input type="text" class="field-input labs-mono" id="ctfPinInput" placeholder="Operator PIN" required autocomplete="off" />
                <input type="text" class="field-input labs-mono" id="ctfHandleInput" placeholder="Handle / Alias (optional)" autocomplete="off" />
              </div>
              <button type="submit" class="action-btn primary" id="ctfLoginBtn">Authenticate to KHI-VAULT</button>
            </form>
            <div class="crypto-status" id="ctfAuthStatus" style="display:none;"></div>
          </div>
        </div>

        <!-- PHASE A: Convincing Fake Root Panel (Stealth Capture) -->
        <div class="ctf-root-panel" id="ctfRootPanel" style="display:none;">
          <div class="labs-card-head">
            <span class="emerald" id="ctfRootBanner">ROOT ACCESS GRANTED — KHI-VAULT-01 #</span>
            <span class="chip emerald">UID=0</span>
          </div>
          <pre class="labs-pre ctf-root-pre" id="ctfRootFiles"></pre>
          <div class="labs-btn-row">
            <button type="button" class="action-btn primary" id="ctfExfilBtn">Exfiltrate root_flag.txt &amp; master_aes256.key</button>
          </div>
        </div>

        <!-- PHASE B: Counter-Intrusion Debrief Reveal -->
        <div class="ctf-trap-panel" id="ctfTrapPanel" style="display:none;">
          <div class="labs-card-head">
            <span class="crimson">[SENTINEL COUNTER-INTRUSION // HONEYPOT TRIPPED]</span>
            <span class="chip crimson" id="ctfCapRefBadge">CAP-0000</span>
          </div>
          <p class="ctf-trap-desc">Nice work cracking the staging backup — you walked straight into <b>KHI-VAULT</b>, an active deception trap protecting this portfolio. Your session telemetry was logged privately to Sentinel SOC.</p>
          <div class="labs-kv-grid" id="ctfFingerprintGrid"></div>
          <div class="ctf-flag-box">
            <span class="ctf-flag-lbl">TROPHY FLAG</span>
            <code class="ctf-flag-val" id="ctfTrophyFlag">—</code>
            <button type="button" class="chip cyan" id="ctfCopyFlagBtn">Copy Flag</button>
          </div>
          <div class="labs-btn-row">
            <button type="button" class="action-btn" id="ctfOpenSentinelBtn">View Live Arc in Sentinel SOC →</button>
            <button type="button" class="action-btn" id="ctfResetBtn">Play Again</button>
          </div>
        </div>
      </section>

      <!-- TAB 6: CISCO CIDR & VLSM CALCULATOR -->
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

  // Helper to slide active pill & switch tabs programmatically
  const tabGroup = container.querySelector('#labsTabGroup');
  const tabSlider = container.querySelector('#labsTabSlider');
  const positionLabsSlider = () => {
    if (!tabSlider) return;
    const activeBtn = container.querySelector(`[data-labs-tab="${activeTab}"]`);
    if (!activeBtn || !activeBtn.offsetWidth) return;
    tabSlider.style.width = `${activeBtn.offsetWidth}px`;
    tabSlider.style.height = `${activeBtn.offsetHeight}px`;
    tabSlider.style.transform = `translate3d(${activeBtn.offsetLeft}px, ${activeBtn.offsetTop}px, 0)`;
  };
  if (tabGroup && typeof ResizeObserver !== 'undefined') {
    new ResizeObserver(() => positionLabsSlider()).observe(tabGroup);
  }
  requestAnimationFrame(positionLabsSlider);

  const switchTab = (tabId) => {
    activeTab = tabId;
    let activeBtn = null;
    container.querySelectorAll('[data-labs-tab]').forEach((b) => {
      const isAct = b.dataset.labsTab === tabId;
      b.classList.toggle('active', isAct);
      if (isAct) activeBtn = b;
    });
    container.querySelectorAll('[data-labs-pane]').forEach((p) => p.classList.toggle('active', p.dataset.labsPane === tabId));
    if (activeBtn && window.innerWidth <= 900) {
      activeBtn.scrollIntoView({ behavior: 'smooth', inline: 'center', block: 'nearest' });
    }
    positionLabsSlider();
  };

  container.querySelectorAll('[data-labs-tab]').forEach((btn) => {
    btn.addEventListener('click', () => {
      switchTab(btn.dataset.labsTab);
      ctx.sound.playClick();
    });
  });

  // ── 1. Crypto Sandbox ──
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
    passInput.value = generateStrongPassword({ length: 24 }).password;
    ctx.sound.playClick();
    ctx.toast('Generated 24-char CSPRNG key');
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

  // ── 2. Strong Password Maker ──
  const pwOutputEl = container.querySelector('#labPwOutput');
  const pwMeterFill = container.querySelector('#labPwMeterFill');
  const pwEntropyEl = container.querySelector('#labPwEntropy');
  const pwTierEl = container.querySelector('#labPwTier');
  const pwCrackEl = container.querySelector('#labPwCrack');
  const pwRandomCtrls = container.querySelector('#labPwRandomCtrls');
  const pwPhraseCtrls = container.querySelector('#labPwPhraseCtrls');
  const pwLenSlider = container.querySelector('#labPwLenSlider');
  const pwLenVal = container.querySelector('#labPwLenVal');
  const pwWordsSlider = container.querySelector('#labPwWordsSlider');
  const pwWordsVal = container.querySelector('#labPwWordsVal');
  const pwBatchList = container.querySelector('#labPwBatchList');

  const syncPwControls = () => {
    const isPhrase = pwState.mode === 'phrase';
    container.querySelectorAll('[data-pw-mode]').forEach((b) => b.classList.toggle('active', b.dataset.pwMode === pwState.mode));
    pwRandomCtrls.style.display = isPhrase ? 'none' : '';
    pwPhraseCtrls.style.display = isPhrase ? '' : 'none';
    pwLenSlider.value = String(pwState.length);
    pwLenVal.textContent = String(pwState.length);
    pwWordsSlider.value = String(pwState.words);
    pwWordsVal.textContent = String(pwState.words);
  };

  const renderPwBatch = () => {
    const list = Array.from({ length: 5 }, () => generateStrongPassword(pwState));
    pwBatchList.innerHTML = list.map((item, idx) => `
      <div class="pw-batch-row">
        <code class="pw-batch-code">${escapeHtml(item.password)}</code>
        <span class="ins-v ${item.cls} tabular" style="font-size:9px;white-space:nowrap;">${item.entropy}b</span>
        <button type="button" class="ins-inline-btn" data-batch-copy="${idx}">Copy</button>
      </div>
    `).join('');
    pwBatchList.querySelectorAll('[data-batch-copy]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const idx = Number(btn.dataset.batchCopy);
        ctx.copyText(list[idx].password, 'Copied generated password');
      });
    });
  };

  const renderPassword = () => {
    syncPwControls();
    const res = generateStrongPassword(pwState);
    currentPw = res.password;
    pwOutputEl.textContent = res.password;
    pwEntropyEl.textContent = `${res.entropy} bits`;
    pwTierEl.textContent = res.tier;
    pwTierEl.className = `soc-kpi-val ${res.cls}`;
    pwCrackEl.textContent = res.crackTime;
    pwMeterFill.style.width = `${res.pct}%`;
    pwMeterFill.className = `pw-meter-fill ${res.cls}`;
    renderPwBatch();
  };

  container.querySelectorAll('[data-pw-mode]').forEach((btn) => {
    btn.addEventListener('click', () => {
      pwState.mode = btn.dataset.pwMode;
      ctx.sound.playClick();
      renderPassword();
    });
  });

  container.querySelectorAll('[data-pw-preset]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const p = btn.dataset.pwPreset;
      if (p === 'bank') {
        Object.assign(pwState, { mode: 'random', length: 20, upper: true, lower: true, digits: true, symbols: true, noAmbiguous: true });
      } else if (p === 'vault') {
        Object.assign(pwState, { mode: 'random', length: 32, upper: true, lower: true, digits: true, symbols: true, noAmbiguous: false });
      } else if (p === 'wpa') {
        Object.assign(pwState, { mode: 'random', length: 63, upper: true, lower: true, digits: true, symbols: true, noAmbiguous: false });
      } else if (p === 'phrase') {
        Object.assign(pwState, { mode: 'phrase', words: 5, separator: '-', titleCase: true, includeNumber: true });
      }
      container.querySelector('#pwOptUpper').checked = pwState.upper;
      container.querySelector('#pwOptLower').checked = pwState.lower;
      container.querySelector('#pwOptDigits').checked = pwState.digits;
      container.querySelector('#pwOptSymbols').checked = pwState.symbols;
      container.querySelector('#pwOptNoAmb').checked = pwState.noAmbiguous;
      container.querySelector('#pwOptSep').value = pwState.separator;
      container.querySelector('#pwOptTitle').checked = pwState.titleCase;
      container.querySelector('#pwOptNum').checked = pwState.includeNumber;
      ctx.sound.playClick();
      renderPassword();
    });
  });

  pwLenSlider.addEventListener('input', () => {
    pwState.length = Number(pwLenSlider.value);
    renderPassword();
  });
  pwWordsSlider.addEventListener('input', () => {
    pwState.words = Number(pwWordsSlider.value);
    renderPassword();
  });
  container.querySelector('#pwOptUpper').addEventListener('change', (e) => { pwState.upper = e.target.checked; renderPassword(); });
  container.querySelector('#pwOptLower').addEventListener('change', (e) => { pwState.lower = e.target.checked; renderPassword(); });
  container.querySelector('#pwOptDigits').addEventListener('change', (e) => { pwState.digits = e.target.checked; renderPassword(); });
  container.querySelector('#pwOptSymbols').addEventListener('change', (e) => { pwState.symbols = e.target.checked; renderPassword(); });
  container.querySelector('#pwOptNoAmb').addEventListener('change', (e) => { pwState.noAmbiguous = e.target.checked; renderPassword(); });
  container.querySelector('#pwOptSep').addEventListener('change', (e) => { pwState.separator = e.target.value; renderPassword(); });
  container.querySelector('#pwOptTitle').addEventListener('change', (e) => { pwState.titleCase = e.target.checked; renderPassword(); });
  container.querySelector('#pwOptNum').addEventListener('change', (e) => { pwState.includeNumber = e.target.checked; renderPassword(); });

  container.querySelector('#labPwCopyBtn').addEventListener('click', () => {
    ctx.copyText(currentPw, 'Copied strong password');
  });
  container.querySelector('#labPwRegenBtn').addEventListener('click', () => {
    ctx.sound.playClick();
    renderPassword();
  });
  container.querySelector('#labPwBatchBtn').addEventListener('click', () => {
    ctx.sound.playClick();
    renderPwBatch();
  });
  container.querySelector('#labPwSendAes').addEventListener('click', () => {
    passInput.value = currentPw;
    switchTab('crypto');
    ctx.sound.playClick();
    ctx.toast('Password loaded into AES-256-GCM Vault');
  });
  container.querySelector('#labPwSendHash').addEventListener('click', () => {
    hashInput.value = currentPw;
    switchTab('hash');
    ctx.sound.playClick();
    renderHashes();
    ctx.toast('Password loaded into HashLab');
  });

  // ── 3. HashLab // Text-to-Hash (Hashcat Format) ──
  const hashInput = container.querySelector('#labHashInput');
  const hashSalt = container.querySelector('#labHashSalt');
  const hashCaseBtn = container.querySelector('#labHashCaseBtn');
  const hashTableEl = container.querySelector('#labHashTable');
  const hashVerifyInput = container.querySelector('#labHashVerifyInput');
  const hashVerifyOut = container.querySelector('#labHashVerifyOut');

  const renderHashVerify = () => {
    const raw = hashVerifyInput.value.trim();
    if (!raw) {
      hashVerifyOut.className = 'crypto-status';
      hashVerifyOut.innerHTML = `<span class="crypto-dot"></span><span>Enter or paste a hash above to identify its algorithm &amp; verify against current plaintext.</span>`;
      return;
    }
    const idMatches = identifyHash(raw);
    const liveHit = latestHashes.find((h) => h.hash.toLowerCase() === raw.toLowerCase());
    if (liveHit) {
      hashVerifyOut.className = 'crypto-status ok';
      hashVerifyOut.innerHTML = `<span class="crypto-dot"></span><span>MATCH FOUND — Exact ${liveHit.name} (Hashcat -m ${liveHit.mode}) match for current plaintext!</span>`;
    } else if (idMatches.length) {
      const desc = idMatches.map((m) => `${m.name} (-m ${m.mode})`).join(' / ');
      hashVerifyOut.className = 'crypto-status warn';
      hashVerifyOut.innerHTML = `<span class="crypto-dot"></span><span>Identified format: ${desc} — does NOT match current plaintext.</span>`;
    } else {
      hashVerifyOut.className = 'crypto-status fail';
      hashVerifyOut.innerHTML = `<span class="crypto-dot"></span><span>Unrecognized hash format (expected MD5/NTLM/SHA-1/SHA-256/SHA-384/SHA-512/bcrypt/PBKDF2).</span>`;
    }
  };

  const renderHashes = async () => {
    const list = await computeHashSuite(hashInput.value, hashSalt.value);
    latestHashes = list;
    const fmt = (h) => (hashUpper ? h.toUpperCase() : h);
    hashTableEl.innerHTML = list.map((row, idx) => `
      <div class="hash-row">
        <div class="hash-meta">
          <span class="hash-alg">${row.name}</span>
          <span class="hash-mode-pill">-m ${row.mode}</span>
          <span class="hash-bits">${row.bits}b</span>
        </div>
        <code class="hash-digest">${escapeHtml(fmt(row.hash))}</code>
        <div class="hash-row-actions">
          <button type="button" class="ins-inline-btn" data-hash-copy="${idx}">Copy</button>
          <button type="button" class="ins-inline-btn" data-hash-cli="${idx}" title="Copy Hashcat CLI example">CLI</button>
        </div>
      </div>
    `).join('');

    hashTableEl.querySelectorAll('[data-hash-copy]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const row = list[Number(btn.dataset.hashCopy)];
        ctx.copyText(fmt(row.hash), `Copied ${row.name} (-m ${row.mode}) hash`);
      });
    });
    hashTableEl.querySelectorAll('[data-hash-cli]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const row = list[Number(btn.dataset.hashCli)];
        ctx.copyText(row.cli, `Copied Hashcat command for -m ${row.mode}`);
      });
    });

    renderHashVerify();
  };

  hashInput.addEventListener('input', renderHashes);
  hashSalt.addEventListener('input', renderHashes);
  hashVerifyInput.addEventListener('input', renderHashVerify);
  hashCaseBtn.addEventListener('click', () => {
    hashUpper = !hashUpper;
    hashCaseBtn.classList.toggle('active', hashUpper);
    ctx.sound.playClick();
    renderHashes();
  });
  container.querySelector('#labHashCopyAllBtn').addEventListener('click', () => {
    const fmt = (h) => (hashUpper ? h.toUpperCase() : h);
    const dump = latestHashes.map((r) => `${r.name} (-m ${r.mode}): ${fmt(r.hash)}`).join('\n');
    ctx.copyText(dump, 'Copied all 8 Hashcat digests');
  });

  // ── 4. Live Domain Security & DNS Auditor ──
  const netDomainInput = container.querySelector('#labNetDomainInput');
  const netRunBtn = container.querySelector('#labNetRunBtn');
  const netResultsEl = container.querySelector('#labNetResults');
  const netRecentCard = container.querySelector('#labNetRecentCard');
  const netRecentBar = container.querySelector('#labNetRecentBar');

  const gradeCls = (g) => {
    if (g === 'A+' || g === 'A') return 'emerald';
    if (g === 'B') return 'cyan';
    if (g === 'C') return 'amber';
    return 'crimson';
  };

  const renderRecentAudits = (list) => {
    if (!Array.isArray(list) || !list.length) {
      netRecentCard.style.display = 'none';
      return;
    }
    netRecentCard.style.display = '';
    netRecentBar.innerHTML = list.map((a) => `
      <button type="button" class="chip ${gradeCls(a.grade)}" data-net-recent="${escapeHtml(a.domain)}">
        <span>${escapeHtml(a.domain)}</span>
        <b>${escapeHtml(a.grade)} (${a.score})</b>
      </button>
    `).join('');
    netRecentBar.querySelectorAll('[data-net-recent]').forEach((btn) => {
      btn.addEventListener('click', () => {
        netDomainInput.value = btn.dataset.netRecent;
        runDomainAudit(btn.dataset.netRecent);
      });
    });
  };

  const loadRecentAudits = async () => {
    try {
      const r = await fetch('/api/netcheck?recent=1', { cache: 'no-store' });
      if (!r.ok) return;
      const d = await r.json();
      if (d.ok && Array.isArray(d.recentAudits)) renderRecentAudits(d.recentAudits);
    } catch {}
  };

  const runDomainAudit = async (domainArg) => {
    const domain = String(domainArg ?? netDomainInput.value ?? '').trim();
    if (!domain) return;
    netRunBtn.disabled = true;
    netRunBtn.textContent = 'Auditing...';
    netResultsEl.innerHTML = `<div class="crypto-status"><span class="crypto-dot"></span><span>Running live DNS, TLS certificate &amp; HTTP security header audit for <b>${escapeHtml(domain)}</b>...</span></div>`;
    ctx.sound.playClick();

    try {
      const r = await fetch(`/api/netcheck?domain=${encodeURIComponent(domain)}`, { cache: 'no-store' });
      const data = await r.json();
      if (!r.ok || !data.ok) {
        netResultsEl.innerHTML = `<div class="crypto-status fail"><span class="crypto-dot"></span><span>${escapeHtml(data.error || 'Audit failed')}</span></div>`;
        ctx.toast(data.error || 'Audit failed', 'danger');
        return;
      }

      const gCls = gradeCls(data.grade);
      const tls = data.tls || {};
      const dns = data.dns || {};
      const hdrs = Array.isArray(data.headers) ? data.headers : [];

      netResultsEl.innerHTML = `
        <div class="net-grade-row">
          <div class="net-grade-badge ${gCls}">
            <div class="net-grade-letter">${escapeHtml(data.grade)}</div>
            <div class="net-grade-score tabular">${data.score}/100</div>
          </div>
          <div class="net-kpi-grid">
            <div class="soc-kpi">
              <div class="soc-kpi-lbl">DOMAIN &amp; STORAGE</div>
              <div class="soc-kpi-val cyan" style="font-size:12px;">${escapeHtml(data.domain)}</div>
              <div class="soc-kpi-lbl" style="margin-top:2px;">SAVED: ${data.storage === 'neon' ? 'NEON POSTGRES' : 'MEMORY'}</div>
            </div>
            <div class="soc-kpi">
              <div class="soc-kpi-lbl">TLS &amp; EXPIRY</div>
              <div class="soc-kpi-val ${tls.available && tls.daysLeft > 14 ? 'emerald' : 'amber'}" style="font-size:12px;">
                ${tls.available ? `${escapeHtml(tls.protocol)} · ${tls.daysLeft ?? '—'}d left` : 'Unavailable'}
              </div>
              <div class="soc-kpi-lbl" style="margin-top:2px;">${escapeHtml(tls.issuer || '—')}</div>
            </div>
            <div class="soc-kpi">
              <div class="soc-kpi-lbl">LATENCY &amp; HTTP</div>
              <div class="soc-kpi-val tabular" style="font-size:12px;">${data.latencyMs} ms · HTTP ${data.httpStatus}</div>
              <div class="soc-kpi-lbl" style="margin-top:2px;">${escapeHtml(data.server || '—')}</div>
            </div>
            <div class="soc-kpi">
              <div class="soc-kpi-lbl">EMAIL AUTH</div>
              <div class="soc-kpi-val ${dns.hasSpf && dns.hasDmarc ? 'emerald' : 'amber'}" style="font-size:12px;">
                SPF: ${dns.hasSpf ? 'PASS' : 'NO'} · DMARC: ${dns.hasDmarc ? 'PASS' : 'NO'}
              </div>
              <div class="soc-kpi-lbl" style="margin-top:2px;">IPv4: ${escapeHtml((dns.a || [])[0] || '—')}</div>
            </div>
          </div>
        </div>

        <div class="labs-grid" style="margin-top:8px;">
          <div class="labs-card">
            <div class="labs-card-head">
              <span>HTTP SECURITY HEADERS (${hdrs.filter((x) => x.pass).length}/${hdrs.length} PASS)</span>
            </div>
            <div class="net-headers-list">
              ${hdrs.map((c) => `
                <div class="net-hdr-row">
                  <span class="ev-status ${c.pass ? 'blocked' : 'logged'}">${c.pass ? 'PASS' : 'MISS'}</span>
                  <div class="net-hdr-main">
                    <div class="net-hdr-key">${escapeHtml(c.key)} <span class="ins-k">(+${c.points})</span></div>
                    <div class="net-hdr-val">${escapeHtml(c.value)}</div>
                  </div>
                </div>
              `).join('')}
            </div>
          </div>

          <div class="labs-card">
            <div class="labs-card-head">
              <span>LIVE DNS RECORDS &amp; TLS CERT</span>
            </div>
            <div class="net-dns-grid">
              <div class="labs-kv"><span class="ins-k">A (IPv4)</span><span class="ins-v cyan labs-mono">${escapeHtml((dns.a || []).join(', ') || '—')}</span></div>
              <div class="labs-kv"><span class="ins-k">AAAA (IPv6)</span><span class="ins-v labs-mono">${escapeHtml((dns.aaaa || []).slice(0, 2).join(', ') || '—')}</span></div>
              <div class="labs-kv"><span class="ins-k">NS</span><span class="ins-v labs-mono">${escapeHtml((dns.ns || []).slice(0, 3).join(', ') || '—')}</span></div>
              <div class="labs-kv"><span class="ins-k">MX</span><span class="ins-v amber labs-mono">${escapeHtml((dns.mx || []).slice(0, 2).join(', ') || '—')}</span></div>
              <div class="labs-kv"><span class="ins-k">DMARC</span><span class="ins-v ${dns.hasDmarc ? 'emerald' : 'crimson'} labs-mono">${escapeHtml(dns.dmarc ? dns.dmarc.slice(0, 64) : 'Not configured')}</span></div>
              <div class="labs-kv"><span class="ins-k">TLS CIPHER</span><span class="ins-v labs-mono">${escapeHtml(tls.cipher || '—')}</span></div>
              <div class="labs-kv"><span class="ins-k">VALID TO</span><span class="ins-v tabular">${escapeHtml(tls.validTo || '—')} (${tls.sanCount || 0} SANs)</span></div>
            </div>
          </div>
        </div>
      `;

      renderRecentAudits(data.recentAudits || []);
      ctx.toast(`Audit complete: ${data.domain} graded ${data.grade} (${data.score}/100)`);
      ctx.sound.playWindowSnap();
    } catch {
      netResultsEl.innerHTML = `<div class="crypto-status fail"><span class="crypto-dot"></span><span>Unable to reach /api/netcheck.</span></div>`;
    } finally {
      netRunBtn.disabled = false;
      netRunBtn.textContent = 'Run Live Audit';
    }
  };

  netRunBtn.addEventListener('click', () => runDomainAudit());
  netDomainInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      runDomainAudit();
    }
  });
  container.querySelectorAll('[data-net-preset]').forEach((btn) => {
    btn.addEventListener('click', () => {
      netDomainInput.value = btn.dataset.netPreset;
      runDomainAudit(btn.dataset.netPreset);
    });
  });

  // ── 5b. Red-Team CTF — OPERATION: KHI-VAULT ──
  const ctfReconBtn = container.querySelector('#ctfReconBtn');
  const ctfSendHashBtn = container.querySelector('#ctfSendHashBtn');
  const ctfReconOut = container.querySelector('#ctfReconOut');
  const ctfTask1Badge = container.querySelector('#ctfTask1Badge');
  const ctfTask2Badge = container.querySelector('#ctfTask2Badge');
  const ctfTask3Badge = container.querySelector('#ctfTask3Badge');
  const ctfB64Input = container.querySelector('#ctfB64Input');
  const ctfDecodeBtn = container.querySelector('#ctfDecodeBtn');
  const ctfTask2Status = container.querySelector('#ctfTask2Status');
  const ctfAuthForm = container.querySelector('#ctfAuthForm');
  const ctfUserInput = container.querySelector('#ctfUserInput');
  const ctfPinInput = container.querySelector('#ctfPinInput');
  const ctfHandleInput = container.querySelector('#ctfHandleInput');
  const ctfLoginBtn = container.querySelector('#ctfLoginBtn');
  const ctfAuthStatus = container.querySelector('#ctfAuthStatus');
  const ctfRootPanel = container.querySelector('#ctfRootPanel');
  const ctfRootBanner = container.querySelector('#ctfRootBanner');
  const ctfRootFiles = container.querySelector('#ctfRootFiles');
  const ctfExfilBtn = container.querySelector('#ctfExfilBtn');
  const ctfTrapPanel = container.querySelector('#ctfTrapPanel');
  const ctfCapRefBadge = container.querySelector('#ctfCapRefBadge');
  const ctfFingerprintGrid = container.querySelector('#ctfFingerprintGrid');
  const ctfTrophyFlag = container.querySelector('#ctfTrophyFlag');
  const ctfCopyFlagBtn = container.querySelector('#ctfCopyFlagBtn');
  const ctfOpenSentinelBtn = container.querySelector('#ctfOpenSentinelBtn');
  const ctfResetBtn = container.querySelector('#ctfResetBtn');

  let ctfStartedAt = Date.now();
  let ctfStagingData = null;
  let ctfCaptureId = null;

  ctfReconBtn?.addEventListener('click', async () => {
    ctfStartedAt = Date.now();
    ctfReconBtn.disabled = true;
    ctfReconBtn.textContent = 'Scanning...';
    ctx.sound.playClick();
    try {
      const [robRes, stgRes] = await Promise.all([
        fetch('/robots.txt', { cache: 'no-store' }),
        fetch('/api/vault-staging', { cache: 'no-store' }),
      ]);
      const robTxt = robRes.ok ? await robRes.text() : '(robots.txt unavailable)';
      const stg = await stgRes.json().catch(() => ({}));
      if (!stgRes.ok || !stg.ok) {
        ctfReconOut.textContent = stg.error || 'Failed to enumerate /api/vault-staging.';
        return;
      }
      ctfStagingData = stg;
      ctfReconOut.textContent = `=== /robots.txt (HTTP ${robRes.status}) ===\n${robTxt.trim()}\n\n=== /api/vault-staging (HTTP ${stgRes.status}) ===\n${stg.leakedConfig}`;
      ctfTask1Badge.textContent = 'SOLVED';
      ctfTask1Badge.className = 'chip emerald';
      ctfB64Input.value = stg.staging_note_b64 || '';
      ctfUserInput.value = 'netops_khi';
      ctfSendHashBtn.disabled = false;
      ctx.toast('Found leaked staging config in /api/vault-staging');
    } catch {
      ctfReconOut.textContent = 'Unable to reach /api/vault-staging.';
    } finally {
      ctfReconBtn.disabled = false;
      ctfReconBtn.textContent = 'Scan /robots.txt & Staging';
    }
  });

  ctfSendHashBtn?.addEventListener('click', () => {
    if (!ctfStagingData?.pin_md5) return;
    hashPlainInput.value = ctfPinInput.value.trim() || 'KHI-2486';
    hashVerifyInput.value = ctfStagingData.pin_md5;
    switchTab('hash');
    refreshHashLab();
    ctx.sound.playClick();
    ctx.toast('Sent staging MD5 hash to HashLab');
  });

  ctfDecodeBtn?.addEventListener('click', () => {
    const raw = ctfB64Input.value.trim();
    if (!raw) {
      ctfTask2Status.className = 'crypto-status fail';
      ctfTask2Status.textContent = 'Paste a base64 token from Task 01 first.';
      return;
    }
    try {
      const decoded = atob(raw).trim();
      ctfPinInput.value = decoded;
      ctfTask2Badge.textContent = 'DECODED';
      ctfTask2Badge.className = 'chip emerald';
      ctfTask2Status.className = 'crypto-status ok';
      ctfTask2Status.textContent = `Decoded token → ${decoded} (copied into Task 03 PIN field).`;
      ctx.sound.playWindowSnap();
    } catch {
      ctfTask2Status.className = 'crypto-status fail';
      ctfTask2Status.textContent = 'Invalid Base64 string.';
    }
  });

  ctfAuthForm?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const username = ctfUserInput.value.trim();
    const pin = ctfPinInput.value.trim();
    const handle = ctfHandleInput.value.trim() || 'anonymous';
    const elapsedSec = Math.max(1, Math.round((Date.now() - ctfStartedAt) / 1000));
    ctfLoginBtn.disabled = true;
    ctfLoginBtn.textContent = 'Authenticating...';
    ctfAuthStatus.style.display = 'none';
    ctx.sound.playClick();
    try {
      const r = await fetch('/api/vault-auth', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'login', username, pin, handle, elapsedSec }),
      });
      const data = await r.json().catch(() => ({}));
      if (!r.ok || !data.ok) {
        ctfAuthStatus.className = 'crypto-status fail';
        ctfAuthStatus.textContent = data.error || 'Authentication denied.';
        ctfAuthStatus.style.display = 'flex';
        return;
      }
      ctfCaptureId = data.captureId || null;
      ctfTask3Badge.textContent = 'ROOT';
      ctfTask3Badge.className = 'chip emerald';
      ctfRootBanner.textContent = `ROOT ACCESS GRANTED — ${data.sessionBanner}`;
      const listing = (data.files || []).map((f) => `${f.perms}  1 root root  ${f.size.padEnd(6, ' ')}  ${f.name}`).join('\n');
      ctfRootFiles.textContent = `${data.motd}\n\nroot@KHI-VAULT-01:~# ls -la\n${listing}`;
      ctfRootPanel.style.display = 'flex';
      ctfTrapPanel.style.display = 'none';
      if (data.event) {
        window.dispatchEvent(new CustomEvent('ya:ctf-trapped', { detail: data.event }));
      }
      ctx.toast('Authenticated to KHI-VAULT-01 as root');
    } catch {
      ctfAuthStatus.className = 'crypto-status fail';
      ctfAuthStatus.textContent = 'Network error reaching /api/vault-auth.';
      ctfAuthStatus.style.display = 'flex';
    } finally {
      ctfLoginBtn.disabled = false;
      ctfLoginBtn.textContent = 'Authenticate to KHI-VAULT';
    }
  });

  ctfExfilBtn?.addEventListener('click', async () => {
    const handle = ctfHandleInput.value.trim() || 'anonymous';
    const pin = ctfPinInput.value.trim();
    const elapsedSec = Math.max(1, Math.round((Date.now() - ctfStartedAt) / 1000));
    ctfExfilBtn.disabled = true;
    ctfExfilBtn.textContent = 'Exfiltrating...';
    ctx.sound.playSurgeAlert?.();
    try {
      const r = await fetch('/api/vault-auth', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'exfil', captureId: ctfCaptureId, pin, handle, elapsedSec }),
      });
      const data = await r.json().catch(() => ({}));
      if (!r.ok || !data.ok) {
        ctx.toast(data.error || 'Exfiltration failed', 'danger');
        return;
      }
      const fp = data.fingerprint || {};
      ctfRootPanel.style.display = 'none';
      ctfTrapPanel.style.display = 'flex';
      ctfCapRefBadge.textContent = data.captureRef || 'CAPTURED';
      ctfTrophyFlag.textContent = data.trophyFlag || '—';
      ctfTask3Badge.textContent = 'TRAPPED';
      ctfTask3Badge.className = 'chip crimson';
      ctfFingerprintGrid.innerHTML = `
        <div class="labs-kv"><span class="ins-k">LOGGED IP</span><span class="ins-v crimson tabular">${escapeLabHtml(fp.ip)}</span></div>
        <div class="labs-kv"><span class="ins-k">LOCATION / ASN</span><span class="ins-v amber">${escapeLabHtml(fp.city)} (${escapeLabHtml(fp.cc)}) · ${escapeLabHtml(fp.asn)}</span></div>
        <div class="labs-kv"><span class="ins-k">SOLVE TIME</span><span class="ins-v cyan tabular">${fp.elapsedSec ?? elapsedSec}s</span></div>
        <div class="labs-kv"><span class="ins-k">TOTAL TRAPPED</span><span class="ins-v tabular">${Number(data.totalTrapped) || 1}</span></div>
        <div class="labs-kv" style="grid-column:1/-1;"><span class="ins-k">USER-AGENT</span><span class="ins-v">${escapeLabHtml(fp.ua)}</span></div>
      `;
      if (data.event) {
        window.dispatchEvent(new CustomEvent('ya:ctf-trapped', { detail: data.event }));
      }
      ctx.toast(`GOTCHA! Logged ${fp.ip} (${data.captureRef})`, 'danger');
    } catch {
      ctx.toast('Network error triggering exfil endpoint', 'danger');
    } finally {
      ctfExfilBtn.disabled = false;
      ctfExfilBtn.textContent = 'Exfiltrate root_flag.txt & master_aes256.key';
    }
  });

  ctfCopyFlagBtn?.addEventListener('click', () => {
    const flag = ctfTrophyFlag.textContent.trim();
    if (flag && flag !== '—') ctx.copyText(flag, 'Copied CTF trophy flag');
  });
  ctfOpenSentinelBtn?.addEventListener('click', () => ctx.openApp('sentinel'));
  ctfResetBtn?.addEventListener('click', () => {
    ctfCaptureId = null;
    ctfStartedAt = Date.now();
    ctfRootPanel.style.display = 'none';
    ctfTrapPanel.style.display = 'none';
    ctfAuthStatus.style.display = 'none';
    ctfTask3Badge.textContent = 'LOCKED';
    ctfTask3Badge.className = 'chip';
  });

  // ── 5. Subnet & VLSM Calculator ──
  const cidrInput = container.querySelector('#labCidrInput');
  const subnetBody = container.querySelector('#labSubnetBody');

  const renderSubnet = () => {
    lastCidr = cidrInput.value;
    const res = calculateSubnet(lastCidr, splitCount);
    if (!res.ok) {
      subnetBody.innerHTML = `<div class="crypto-status fail">${escapeLabHtml(res.error)}</div>`;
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

  renderPassword();
  renderHashes();
  renderSubnet();
  loadRecentAudits();
}
