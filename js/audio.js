/* ═══════════════════════════════════════════════════════════════
   YA//OS 3.0 — Procedural Web Audio Tactile Micro-Sound Engine
   Starts muted to respect browser autoplay policies.
   ═══════════════════════════════════════════════════════════════ */

export class SoundEngine {
  constructor() {
    this.enabled = false;
    this.ctx = null;
    this.lastHoverAt = 0;
  }

  _ensureContext() {
    if (!this.ctx) {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (!AudioCtx) return null;
      try {
        this.ctx = new AudioCtx();
      } catch {
        return null;
      }
    }
    if (this.ctx.state === 'suspended') {
      this.ctx.resume().catch(() => {});
    }
    return this.ctx;
  }

  toggle() {
    this.enabled = !this.enabled;
    if (this.enabled) {
      this._ensureContext();
      this.playWindowOpen();
    }
    return this.enabled;
  }

  _tone({ freq = 520, endFreq = null, type = 'sine', gain = 0.025, duration = 0.07, delay = 0 }) {
    if (!this.enabled) return;
    const ctx = this._ensureContext();
    if (!ctx) return;

    const now = ctx.currentTime + delay;
    const osc = ctx.createOscillator();
    const g = ctx.createGain();
    osc.type = type;
    osc.frequency.setValueAtTime(freq, now);
    if (endFreq !== null) {
      osc.frequency.exponentialRampToValueAtTime(Math.max(40, endFreq), now + duration);
    }

    g.gain.setValueAtTime(0.0001, now);
    g.gain.exponentialRampToValueAtTime(gain, now + 0.008);
    g.gain.exponentialRampToValueAtTime(0.0001, now + duration);

    osc.connect(g);
    g.connect(ctx.destination);
    osc.start(now);
    osc.stop(now + duration + 0.02);
  }

  playClick() {
    this._tone({ freq: 680, endFreq: 420, type: 'triangle', gain: 0.028, duration: 0.045 });
  }

  playHover() {
    const now = performance.now();
    if (now - this.lastHoverAt < 65) return;
    this.lastHoverAt = now;
    this._tone({ freq: 1120, endFreq: 980, type: 'sine', gain: 0.009, duration: 0.028 });
  }

  playWindowOpen() {
    this._tone({ freq: 340, endFreq: 660, type: 'sine', gain: 0.024, duration: 0.095 });
    this._tone({ freq: 520, endFreq: 880, type: 'triangle', gain: 0.012, duration: 0.07, delay: 0.03 });
  }

  playWindowSnap() {
    this._tone({ freq: 240, endFreq: 140, type: 'triangle', gain: 0.036, duration: 0.06 });
    this._tone({ freq: 720, endFreq: 620, type: 'sine', gain: 0.018, duration: 0.04, delay: 0.01 });
  }

  playPalette() {
    this._tone({ freq: 440, endFreq: 740, type: 'sine', gain: 0.022, duration: 0.08 });
    this._tone({ freq: 660, endFreq: 990, type: 'sine', gain: 0.016, duration: 0.07, delay: 0.04 });
  }

  playMitigate() {
    this._tone({ freq: 560, endFreq: 380, type: 'sine', gain: 0.011, duration: 0.045 });
  }

  playSurgeAlert() {
    this._tone({ freq: 260, endFreq: 190, type: 'sawtooth', gain: 0.022, duration: 0.16 });
    this._tone({ freq: 310, endFreq: 220, type: 'triangle', gain: 0.026, duration: 0.18, delay: 0.14 });
    this._tone({ freq: 520, endFreq: 320, type: 'sawtooth', gain: 0.018, duration: 0.22, delay: 0.30 });
  }
}
