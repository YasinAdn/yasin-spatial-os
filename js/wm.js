/* ═══════════════════════════════════════════════════════════════
   YA//OS 3.0 — Tactile Spatial Window Manager (60-120fps)
   1:1 direct drag · Tight spring settle · Zero layout thrashing
   ═══════════════════════════════════════════════════════════════ */

const MOBILE_BP = 900;

export class WindowManager {
  constructor({ workspaceEl, snapGhostEl, manifest, icons, sound, onFocusChange, onStateChange, onInteractChange, onEmptyDoubleClick }) {
    this.workspace = workspaceEl;
    this.snapGhost = snapGhostEl;
    this.manifest = manifest;
    this.icons = icons;
    this.sound = sound;
    this.onFocusChange = onFocusChange || (() => {});
    this.onStateChange = onStateChange || (() => {});
    this.onInteractChange = onInteractChange || (() => {});
    this.onEmptyDoubleClick = onEmptyDoubleClick || (() => {});

    this.windows = new Map();
    this.zCounter = 100;
    this.focusedId = null;
    this.activeMobileApp = 'dossier';
    this.showcaseMode = false;
    this.savedShowcaseOpen = [];
    this.dragState = null;
    this.resizeState = null;
    this.pointerPending = null;
    this.springRaf = null;
    this.wasMobile = this.isMobile();
    this.wsRect = { left: 0, top: 62, w: window.innerWidth, h: window.innerHeight - 138 };

    this._measureWorkspace();
    this._buildAll();
    this._bindGlobal();
    this.applyDefaultLayout();
  }

  isMobile() {
    return window.innerWidth <= MOBILE_BP;
  }

  _measureWorkspace() {
    const r = this.workspace.getBoundingClientRect();
    this.wsRect = {
      left: r.left,
      top: r.top,
      w: Math.max(320, r.width),
      h: Math.max(320, r.height),
    };
  }

  _buildAll() {
    this.manifest.forEach((app) => {
      const el = document.createElement('section');
      el.className = 'spatial-window is-hidden';
      el.dataset.appId = app.id;
      el.setAttribute('aria-label', app.title);

      el.innerHTML = `
        <header class="win-titlebar" data-drag-handle="true">
          <div class="win-controls">
            <button type="button" class="win-dot close" data-action="close" title="Close">
              <svg viewBox="0 0 10 10" fill="none"><path d="M2 2l6 6M8 2L2 8"/></svg>
            </button>
            <button type="button" class="win-dot min" data-action="min" title="Minimize">
              <svg viewBox="0 0 10 10" fill="none"><path d="M2 5h6"/></svg>
            </button>
            <button type="button" class="win-dot max" data-action="max" title="Maximize / Restore">
              <svg viewBox="0 0 10 10" fill="none"><rect x="2" y="2" width="6" height="6" rx="0.5"/></svg>
            </button>
          </div>
          <div class="win-title-wrap">
            <span class="win-title-icon">${this.icons[app.icon] || ''}</span>
            <span class="win-title">${app.title}</span>
          </div>
          <span class="win-badge">${app.badge}</span>
        </header>
        <div class="win-body ${app.id === 'terminal' ? 'no-pad' : ''}" data-body="${app.id}"></div>
        <div class="win-resize win-resize-e" data-resize="e"></div>
        <div class="win-resize win-resize-s" data-resize="s"></div>
        <div class="win-resize win-resize-se" data-resize="se"></div>
      `;

      el.addEventListener('pointerdown', () => this.focus(app.id));

      el.querySelectorAll('[data-action]').forEach((btn) => {
        btn.addEventListener('click', (e) => {
          e.stopPropagation();
          const action = btn.dataset.action;
          if (action === 'close' || action === 'min') this.close(app.id);
          if (action === 'max') this.toggleMaximize(app.id);
        });
      });

      const tb = el.querySelector('.win-titlebar');
      tb.addEventListener('dblclick', (e) => {
        if (this.isMobile() || e.target.closest('button, a, input, select')) return;
        this.toggleMaximize(app.id);
      });
      tb.addEventListener('pointerdown', (e) => this._startDrag(e, app.id));

      // Mobile titlebar swipe left/right to switch adjacent sheets
      let swipeX = 0;
      let swipeY = 0;
      let swipeActive = false;
      tb.addEventListener('touchstart', (e) => {
        if (!this.isMobile() || e.touches.length !== 1 || e.target.closest('button, a, input, select')) {
          swipeActive = false;
          return;
        }
        swipeX = e.touches[0].clientX;
        swipeY = e.touches[0].clientY;
        swipeActive = true;
      }, { passive: true });
      tb.addEventListener('touchend', (e) => {
        if (!swipeActive || !this.isMobile() || !e.changedTouches.length) return;
        swipeActive = false;
        const dx = e.changedTouches[0].clientX - swipeX;
        const dy = e.changedTouches[0].clientY - swipeY;
        if (Math.abs(dx) > 48 && Math.abs(dx) > Math.abs(dy) * 1.4) {
          const curIdx = this.manifest.findIndex((m) => m.id === this.activeMobileApp);
          if (curIdx < 0) return;
          const nextIdx = dx < 0
            ? (curIdx + 1) % this.manifest.length
            : (curIdx - 1 + this.manifest.length) % this.manifest.length;
          try { navigator.vibrate?.(8); } catch {}
          this.open(this.manifest[nextIdx].id);
        }
      }, { passive: true });

      el.querySelectorAll('[data-resize]').forEach((handle) => {
        handle.addEventListener('pointerdown', (e) => this._startResize(e, app.id, handle.dataset.resize));
      });

      this.workspace.appendChild(el);

      this.windows.set(app.id, {
        app,
        el,
        bodyEl: el.querySelector(`[data-body="${app.id}"]`),
        badgeEl: el.querySelector('.win-badge'),
        open: false,
        maximized: false,
        restoreBounds: null,
        x: app.desktop.x,
        y: app.desktop.y,
        tx: app.desktop.x,
        ty: app.desktop.y,
        vx: 0,
        vy: 0,
        w: app.desktop.w,
        h: app.desktop.h,
      });
    });

    // Double-clicking empty desktop space toggles 3D Inspect
    this.workspace.addEventListener('dblclick', (e) => {
      if (!this.isMobile() && e.target === this.workspace) {
        this.onEmptyDoubleClick();
      }
    });
  }

  getBody(id) {
    return this.windows.get(id)?.bodyEl || null;
  }

  setBadge(id, text) {
    const win = this.windows.get(id);
    if (win && win.badgeEl && win.badgeEl.textContent !== text) {
      win.badgeEl.textContent = text;
    }
  }

  _clampBounds(win, x, y, w = win.w, h = win.h) {
    const ws = this.wsRect;
    const cw = Math.min(w, ws.w - 16);
    const ch = Math.min(h, ws.h - 12);
    const cx = Math.max(8, Math.min(x, ws.w - cw - 8));
    const cy = Math.max(6, Math.min(y, Math.max(6, ws.h - ch - 6)));
    return { x: cx, y: cy, w: cw, h: ch };
  }

  // GPU-only position update via CSS vars (preserves smooth open/close scale)
  _applyPos(win) {
    if (this.isMobile()) return;
    win.el.style.setProperty('--wx', `${Math.round(win.x)}px`);
    win.el.style.setProperty('--wy', `${Math.round(win.y)}px`);
  }

  _applySize(win) {
    if (this.isMobile()) return;
    win.el.style.width = `${Math.round(win.w)}px`;
    win.el.style.height = `${Math.round(win.h)}px`;
  }

  _applyTransform(win) {
    this._applySize(win);
    this._applyPos(win);
  }

  _setInteracting(active) {
    document.body.classList.toggle('is-interacting', active);
    this.onInteractChange(active);
  }

  _ensureSpringLoop() {
    if (this.springRaf !== null) return;
    const step = () => {
      let moving = false;
      this.windows.forEach((win) => {
        if (!win.open || win.maximized || this.isMobile()) return;
        if (this.dragState && this.dragState.id === win.app.id) return;

        const dx = win.tx - win.x;
        const dy = win.ty - win.y;
        const stiffness = 0.34;
        const damping = 0.72;
        win.vx = (win.vx + dx * stiffness) * damping;
        win.vy = (win.vy + dy * stiffness) * damping;
        win.x += win.vx;
        win.y += win.vy;
        if (Math.abs(dx) > 0.35 || Math.abs(dy) > 0.35 || Math.abs(win.vx) > 0.15 || Math.abs(win.vy) > 0.15) {
          moving = true;
          win.el.classList.add('is-animating');
        } else {
          win.x = win.tx;
          win.y = win.ty;
          win.vx = 0;
          win.vy = 0;
          win.el.classList.remove('is-animating');
        }
        this._applyPos(win);
      });

      if (moving) {
        this.springRaf = requestAnimationFrame(step);
      } else {
        this.springRaf = null;
      }
    };
    this.springRaf = requestAnimationFrame(step);
  }

  _startDrag(e, id) {
    if (this.isMobile() || e.button !== 0 || e.target.closest('button, a, input, select')) return;
    const win = this.windows.get(id);
    if (!win || !win.open) return;

    this.focus(id);

    if (win.maximized && win.restoreBounds) {
      const ws = this.wsRect;
      const relX = (e.clientX - ws.left) / ws.w;
      win.maximized = false;
      win.el.classList.remove('is-maximized');
      win.w = win.restoreBounds.w;
      win.h = win.restoreBounds.h;
      win.x = win.tx = Math.max(8, Math.min(e.clientX - ws.left - win.w * relX, ws.w - win.w - 8));
      win.y = win.ty = Math.max(6, e.clientY - ws.top - 19);
      this._applyTransform(win);
    }

    win.el.classList.add('is-dragging');
    this._setInteracting(true);
    try { e.currentTarget.setPointerCapture(e.pointerId); } catch {}

    this.dragState = {
      id,
      pointerId: e.pointerId,
      target: e.currentTarget,
      startX: e.clientX,
      startY: e.clientY,
      originX: win.x,
      originY: win.y,
      lastX: e.clientX,
      lastY: e.clientY,
      lastT: performance.now(),
      velX: 0,
      velY: 0,
      snapZone: null,
    };
    e.preventDefault();
  }

  _startResize(e, id, dir) {
    if (this.isMobile() || e.button !== 0) return;
    const win = this.windows.get(id);
    if (!win || !win.open || win.maximized) return;
    this.focus(id);
    this._setInteracting(true);
    try { e.currentTarget.setPointerCapture(e.pointerId); } catch {}
    this.resizeState = {
      id,
      dir,
      pointerId: e.pointerId,
      target: e.currentTarget,
      startX: e.clientX,
      startY: e.clientY,
      originW: win.w,
      originH: win.h,
    };
    e.preventDefault();
    e.stopPropagation();
  }

  _updateSnapGhost(clientX, clientY) {
    const ws = this.wsRect;
    let zone = null;
    if (clientX < 22) zone = 'left';
    else if (clientX > window.innerWidth - 22) zone = 'right';
    else if (clientY < ws.top + 8) zone = 'max';

    if (!zone) {
      this.snapGhost.classList.remove('visible');
      return null;
    }

    let gx = ws.left + 10;
    let gy = ws.top + 6;
    let gw = ws.w - 20;
    let gh = ws.h - 12;

    if (zone === 'left') {
      gw = Math.floor(ws.w / 2) - 15;
    } else if (zone === 'right') {
      gw = Math.floor(ws.w / 2) - 15;
      gx = ws.left + ws.w - gw - 10;
    }

    this.snapGhost.style.left = `${gx}px`;
    this.snapGhost.style.top = `${gy}px`;
    this.snapGhost.style.width = `${gw}px`;
    this.snapGhost.style.height = `${gh}px`;
    this.snapGhost.classList.add('visible');
    return zone;
  }

  _endInteraction() {
    if (this.dragState) {
      const ds = this.dragState;
      const win = this.windows.get(ds.id);
      try { ds.target.releasePointerCapture(ds.pointerId); } catch {}
      this.dragState = null;
      win.el.classList.remove('is-dragging');
      this.snapGhost.classList.remove('visible');
      this._setInteracting(false);

      if (ds.snapZone) {
        this._applySnap(win, ds.snapZone);
        this.sound.playWindowSnap();
      } else {
        const clamped = this._clampBounds(
          win,
          win.x + Math.max(-70, Math.min(70, ds.velX * 1.6)),
          win.y + Math.max(-55, Math.min(55, ds.velY * 1.6))
        );
        win.tx = clamped.x;
        win.ty = clamped.y;
        win.w = clamped.w;
        win.h = clamped.h;
        this._applySize(win);
      }
      this._ensureSpringLoop();
    }
    if (this.resizeState) {
      try { this.resizeState.target.releasePointerCapture(this.resizeState.pointerId); } catch {}
      this.resizeState = null;
      this._setInteracting(false);
    }
  }

  _bindGlobal() {
    window.addEventListener('pointermove', (e) => {
      // Zero-thrash 1:1 drag
      if (this.dragState) {
        const win = this.windows.get(this.dragState.id);
        const ws = this.wsRect;
        const now = performance.now();
        const dt = Math.max(8, now - this.dragState.lastT);
        this.dragState.velX = ((e.clientX - this.dragState.lastX) / dt) * 16;
        this.dragState.velY = ((e.clientY - this.dragState.lastY) / dt) * 16;
        this.dragState.lastX = e.clientX;
        this.dragState.lastY = e.clientY;
        this.dragState.lastT = now;

        const nx = this.dragState.originX + (e.clientX - this.dragState.startX);
        const ny = this.dragState.originY + (e.clientY - this.dragState.startY);
        win.x = win.tx = Math.max(-win.w * 0.45, Math.min(nx, ws.w - win.w * 0.45));
        win.y = win.ty = Math.max(4, Math.min(ny, ws.h - 42));
        this._applyPos(win);
        this.dragState.snapZone = this._updateSnapGhost(e.clientX, e.clientY);
        return;
      }

      if (this.resizeState) {
        const win = this.windows.get(this.resizeState.id);
        const ws = this.wsRect;
        const dx = e.clientX - this.resizeState.startX;
        const dy = e.clientY - this.resizeState.startY;
        if (this.resizeState.dir.includes('e')) {
          win.w = Math.max(win.app.minW, Math.min(this.resizeState.originW + dx, ws.w - win.x - 10));
        }
        if (this.resizeState.dir.includes('s')) {
          win.h = Math.max(win.app.minH, Math.min(this.resizeState.originH + dy, ws.h - win.y - 8));
        }
        this._applySize(win);
        return;
      }

      // Specular glass highlight using cached bounds (zero getBoundingClientRect!)
      if (!this.isMobile() && !this.showcaseMode) {
        this.pointerPending = { x: e.clientX, y: e.clientY };
        if (!this._glowScheduled) {
          this._glowScheduled = true;
          requestAnimationFrame(() => {
            this._glowScheduled = false;
            if (!this.pointerPending) return;
            const px = this.pointerPending.x - this.wsRect.left;
            const py = this.pointerPending.y - this.wsRect.top;
            this.windows.forEach((win) => {
              if (!win.open) return;
              if (px >= win.x && px <= win.x + win.w && py >= win.y && py <= win.y + win.h) {
                win.el.style.setProperty('--mx', `${px - win.x}px`);
                win.el.style.setProperty('--my', `${py - win.y}px`);
              }
            });
          });
        }
      }
    }, { passive: true });

    window.addEventListener('pointerup', () => this._endInteraction());
    window.addEventListener('pointercancel', () => this._endInteraction());

    window.addEventListener('resize', () => {
      this._measureWorkspace();
      const mobile = this.isMobile();
      if (mobile !== this.wasMobile) {
        this.wasMobile = mobile;
        if (mobile) {
          this.windows.forEach((win, id) => {
            win.el.classList.toggle('is-hidden', id !== this.activeMobileApp);
          });
          this.focus(this.activeMobileApp, true);
        } else {
          this.windows.forEach((win) => {
            win.el.classList.toggle('is-hidden', !win.open);
            if (win.open) {
              const clamped = this._clampBounds(win, win.tx, win.ty, win.w, win.h);
              win.x = win.tx = clamped.x;
              win.y = win.ty = clamped.y;
              win.w = clamped.w;
              win.h = clamped.h;
              this._applyTransform(win);
            }
          });
        }
        this._emitState();
      } else if (!mobile) {
        this.windows.forEach((win) => {
          if (!win.open) return;
          if (win.maximized) {
            win.x = win.tx = 10;
            win.y = win.ty = 6;
            win.w = this.wsRect.w - 20;
            win.h = this.wsRect.h - 12;
          } else {
            const clamped = this._clampBounds(win, win.tx, win.ty, win.w, win.h);
            win.x = win.tx = clamped.x;
            win.y = win.ty = clamped.y;
            win.w = clamped.w;
            win.h = clamped.h;
          }
          this._applyTransform(win);
        });
      }
    });
  }

  _applySnap(win, zone) {
    const ws = this.wsRect;
    if (!win.maximized) {
      win.restoreBounds = { x: win.tx, y: win.ty, w: win.w, h: win.h };
    }
    if (zone === 'max') {
      win.maximized = true;
      win.el.classList.add('is-maximized');
      win.x = win.tx = 10;
      win.y = win.ty = 6;
      win.w = ws.w - 20;
      win.h = ws.h - 12;
      this._applyTransform(win);
    } else if (zone === 'left') {
      win.maximized = false;
      win.el.classList.remove('is-maximized');
      win.w = Math.floor(ws.w / 2) - 15;
      win.h = ws.h - 12;
      win.tx = 10;
      win.ty = 6;
      this._applySize(win);
    } else if (zone === 'right') {
      win.maximized = false;
      win.el.classList.remove('is-maximized');
      win.w = Math.floor(ws.w / 2) - 15;
      win.h = ws.h - 12;
      win.tx = ws.w - win.w - 10;
      win.ty = 6;
      this._applySize(win);
    }
  }

  _triggerMorph(win, ms = 220) {
    if (!win?.el) return;
    win.el.classList.add('is-morphing');
    clearTimeout(win._morphTimer);
    win._morphTimer = setTimeout(() => {
      win.el.classList.remove('is-morphing');
    }, ms);
  }

  toggleMaximize(id) {
    const win = this.windows.get(id);
    if (!win || this.isMobile()) return;
    this._triggerMorph(win);
    if (win.maximized && win.restoreBounds) {
      win.maximized = false;
      win.el.classList.remove('is-maximized');
      const clamped = this._clampBounds(win, win.restoreBounds.x, win.restoreBounds.y, win.restoreBounds.w, win.restoreBounds.h);
      win.tx = clamped.x;
      win.ty = clamped.y;
      win.w = clamped.w;
      win.h = clamped.h;
      this._applySize(win);
    } else {
      this._applySnap(win, 'max');
    }
    this.sound.playWindowSnap();
    this._ensureSpringLoop();
  }

  open(id, { multi = false } = {}) {
    if (this.showcaseMode) {
      this.onExitShowcaseRequest?.();
    }
    const win = this.windows.get(id);
    if (!win) return;

    if (this.isMobile()) {
      const prevId = this.activeMobileApp;
      const prevIdx = this.manifest.findIndex((m) => m.id === prevId);
      const nextIdx = this.manifest.findIndex((m) => m.id === id);
      this.activeMobileApp = id;
      this.windows.forEach((w, wid) => {
        const show = wid === id;
        w.open = show;
        w.el.classList.toggle('is-hidden', !show);
        w.el.classList.remove('mobile-enter-left', 'mobile-enter-right');
      });
      if (win.bodyEl) win.bodyEl.scrollTop = 0;
      if (prevId !== id) {
        const animCls = nextIdx >= prevIdx ? 'mobile-enter-right' : 'mobile-enter-left';
        void win.el.offsetWidth;
        win.el.classList.add(animCls);
        clearTimeout(win._enterTimer);
        win._enterTimer = setTimeout(() => win.el.classList.remove('mobile-enter-left', 'mobile-enter-right'), 210);
      }
      this.focus(id, true);
      this.sound.playWindowOpen();
      this._emitState();
      return;
    }

    // Separate app views by default so windows never crowd or overlap (Shift+Click keeps multi-window)
    if (!multi) {
      this.windows.forEach((w, wid) => {
        if (wid !== id && w.open) {
          w.open = false;
          w.el.classList.add('is-hidden');
          w.el.classList.remove('focused');
        }
      });
    }

    if (!win.open) {
      const ws = this.wsRect;
      win.open = true;
      win.maximized = false;
      win.el.classList.remove('is-maximized');
      const cw = Math.min(win.app.desktop.w, ws.w - 28);
      const ch = Math.min(win.app.desktop.h, ws.h - 20);
      win.w = cw;
      win.h = ch;
      if (multi) {
        const clamped = this._clampBounds(win, win.tx, win.ty, cw, ch);
        win.x = win.tx = clamped.x;
        win.y = win.ty = clamped.y;
      } else if (id === 'dossier') {
        win.x = win.tx = Math.max(24, Math.round(ws.w * 0.05));
        win.y = win.ty = Math.max(10, Math.round((ws.h - ch) / 2));
      } else {
        win.x = win.tx = Math.max(14, Math.round((ws.w - cw) / 2));
        win.y = win.ty = Math.max(10, Math.round((ws.h - ch) / 2));
      }
      if (win.bodyEl) win.bodyEl.scrollTop = 0;
      this._applyTransform(win);
      win.el.classList.remove('is-hidden');
      win.el.classList.remove('win-entering');
      void win.el.offsetWidth;
      win.el.classList.add('win-entering');
      clearTimeout(win._enterTimer);
      win._enterTimer = setTimeout(() => win.el.classList.remove('win-entering'), 320);
      this.sound.playWindowOpen();
    }
    this.focus(id);
    this._emitState();
  }

  toggle(id, opts = {}) {
    const win = this.windows.get(id);
    if (!win) return;
    if (this.isMobile()) {
      this.open(id);
      return;
    }
    if (!win.open) {
      this.open(id, opts);
    } else if (this.focusedId === id) {
      this.close(id);
    } else {
      this.open(id, opts);
    }
  }

  close(id) {
    const win = this.windows.get(id);
    if (!win) return;
    if (this.isMobile()) {
      if (id !== 'dossier') this.open('dossier');
      return;
    }
    win.open = false;
    win.el.classList.add('is-hidden');
    win.el.classList.remove('focused');
    if (this.focusedId === id) {
      const next = [...this.windows.values()]
        .filter((w) => w.open)
        .sort((a, b) => Number(b.el.style.zIndex) - Number(a.el.style.zIndex))[0];
      this.focusedId = next ? next.app.id : null;
      if (next) next.el.classList.add('focused');
      this.onFocusChange(this.focusedId);
    }
    this.sound.playClick();
    this._emitState();
  }

  focus(id, silent = false) {
    const win = this.windows.get(id);
    if (!win) return;
    const changed = this.focusedId !== id;
    this.windows.forEach((w) => w.el.classList.remove('focused'));
    win.el.classList.add('focused');
    win.el.style.zIndex = String(++this.zCounter);
    this.focusedId = id;
    if (this.isMobile()) this.activeMobileApp = id;
    if (changed) {
      if (!silent) this.sound.playHover();
      this.onFocusChange(id);
      this._emitState();
    }
  }

  applyDefaultLayout() {
    this._measureWorkspace();
    const ws = this.wsRect;
    if (this.isMobile()) {
      this.open('dossier');
      return;
    }

    this.windows.forEach((win) => {
      win.maximized = false;
      win.el.classList.remove('is-maximized');
      const d = win.app.desktop;
      const isDefault = Boolean(win.app.defaultOpen);
      win.open = isDefault;
      win.el.classList.toggle('is-hidden', !isDefault);
      win.w = Math.min(d.w, ws.w - 28);
      win.h = Math.min(d.h, ws.h - 20);
      if (win.app.id === 'dossier') {
        win.x = win.tx = Math.max(24, Math.round(ws.w * 0.05));
        win.y = win.ty = Math.max(10, Math.round((ws.h - win.h) / 2));
      } else {
        win.x = win.tx = Math.max(14, Math.round((ws.w - win.w) / 2));
        win.y = win.ty = Math.max(10, Math.round((ws.h - win.h) / 2));
      }
      if (win.bodyEl) win.bodyEl.scrollTop = 0;
      this._applyTransform(win);
    });

    this.focus('dossier', true);
    this._emitState();
  }

  tileVisibleWindows() {
    if (this.isMobile()) return;
    const openWins = [...this.windows.values()].filter((w) => w.open);
    if (openWins.length === 0) return;

    const ws = this.wsRect;
    const pad = 14;
    const gap = 12;
    const cols = openWins.length === 1 ? 1 : openWins.length <= 4 ? 2 : 3;
    const rows = Math.ceil(openWins.length / cols);
    const cellW = Math.floor((ws.w - pad * 2 - gap * (cols - 1)) / cols);
    const cellH = Math.floor((ws.h - pad * 2 - gap * (rows - 1)) / rows);

    openWins.forEach((win, i) => {
      const col = i % cols;
      const row = Math.floor(i / cols);
      this._triggerMorph(win);
      win.maximized = false;
      win.el.classList.remove('is-maximized');
      win.w = cellW;
      win.h = cellH;
      win.tx = pad + col * (cellW + gap);
      win.ty = pad + row * (cellH + gap);
      this._applySize(win);
    });

    this.sound.playWindowSnap();
    this._ensureSpringLoop();
  }

  setShowcaseMode(enabled) {
    this.showcaseMode = enabled;
    if (enabled) {
      this.savedShowcaseOpen = [...this.windows.values()].filter((w) => w.open).map((w) => w.app.id);
    } else if (this.isMobile()) {
      this.open(this.activeMobileApp || 'dossier');
    } else if (this.savedShowcaseOpen.length > 0) {
      this.savedShowcaseOpen.forEach((id) => {
        const w = this.windows.get(id);
        if (w) {
          w.open = true;
          w.el.classList.remove('is-hidden');
        }
      });
    }
    this._emitState();
  }

  _emitState() {
    const state = {};
    this.windows.forEach((w, id) => {
      state[id] = { open: w.open, focused: this.focusedId === id };
    });
    this.onStateChange(state, this.focusedId);
  }
}
