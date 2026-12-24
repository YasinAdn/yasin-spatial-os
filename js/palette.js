/* ═══════════════════════════════════════════════════════════════
   YA//OS 3.0 — Spotlight Command Palette (⌘K / Ctrl+K)
   Fuzzy search over apps, all 15 projects, and OS actions
   ═══════════════════════════════════════════════════════════════ */

export class CommandPalette {
  constructor({ backdropEl, getItems, sound }) {
    this.backdrop = backdropEl;
    this.getItems = getItems;
    this.sound = sound;
    this.isOpen = false;
    this.filtered = [];
    this.selectedIdx = 0;

    this.input = this.backdrop.querySelector('#paletteInput');
    this.list = this.backdrop.querySelector('#paletteList');

    this.backdrop.addEventListener('click', (e) => {
      if (e.target === this.backdrop) this.close();
    });

    this.input.addEventListener('input', () => {
      this.selectedIdx = 0;
      this._render();
    });

    this.input.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        this.close();
      } else if (e.key === 'ArrowDown') {
        e.preventDefault();
        if (this.filtered.length) {
          this.selectedIdx = (this.selectedIdx + 1) % this.filtered.length;
          this._updateSelection();
        }
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        if (this.filtered.length) {
          this.selectedIdx = (this.selectedIdx - 1 + this.filtered.length) % this.filtered.length;
          this._updateSelection();
        }
      } else if (e.key === 'Enter') {
        e.preventDefault();
        this._execute(this.selectedIdx);
      }
    });
  }

  open() {
    this.isOpen = true;
    this.input.value = '';
    this.selectedIdx = 0;
    this.backdrop.setAttribute('aria-hidden', 'false');
    this.backdrop.classList.add('open');
    this._render();
    this.sound.playPalette();
    setTimeout(() => this.input.focus(), 40);
  }

  close() {
    if (!this.isOpen) return;
    this.isOpen = false;
    this.input.blur();
    this.backdrop.setAttribute('aria-hidden', 'true');
    this.backdrop.classList.remove('open');
  }

  toggle() {
    if (this.isOpen) this.close();
    else this.open();
  }

  _render() {
    const q = this.input.value.trim().toLowerCase();
    const all = this.getItems();
    this.filtered = all.filter((item) => {
      if (!q) return true;
      return (
        item.title.toLowerCase().includes(q) ||
        item.sub.toLowerCase().includes(q) ||
        item.group.toLowerCase().includes(q)
      );
    });

    if (!this.filtered.length) {
      const emptyEl = document.createElement('div');
      emptyEl.className = 'palette-empty';
      emptyEl.textContent = `No commands matching "${this.input.value}"`;
      this.list.replaceChildren(emptyEl);
      return;
    }

    const groups = new Map();
    this.filtered.forEach((item, flatIdx) => {
      if (!groups.has(item.group)) groups.set(item.group, []);
      groups.get(item.group).push({ item, flatIdx });
    });

    const frag = document.createDocumentFragment();
    groups.forEach((entries, groupName) => {
      const head = document.createElement('div');
      head.className = 'palette-group-label';
      head.textContent = groupName;
      frag.appendChild(head);

      entries.forEach(({ item, flatIdx }) => {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = `palette-item ${flatIdx === this.selectedIdx ? 'selected' : ''}`;
        btn.dataset.idx = String(flatIdx);
        btn.innerHTML = `
          <span class="palette-item-icon">${item.icon}</span>
          <span class="palette-item-body">
            <div class="palette-item-title">${item.title}</div>
            <div class="palette-item-sub">${item.sub}</div>
          </span>
          <span class="palette-item-tag">${item.tag}</span>
        `;
        btn.addEventListener('mouseenter', () => {
          this.selectedIdx = flatIdx;
          this._updateSelection();
        });
        btn.addEventListener('click', () => this._execute(flatIdx));
        frag.appendChild(btn);
      });
    });

    this.list.replaceChildren(frag);
  }

  _updateSelection() {
    this.list.querySelectorAll('.palette-item').forEach((el) => {
      const active = Number(el.dataset.idx) === this.selectedIdx;
      el.classList.toggle('selected', active);
      if (active) el.scrollIntoView({ block: 'nearest' });
    });
  }

  _execute(idx) {
    const item = this.filtered[idx];
    if (!item) return;
    this.close();
    this.sound.playClick();
    item.run();
  }
}
