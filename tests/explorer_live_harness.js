// A small interactive DOM stub for running the shipped explorer.js under Node: clicks, typing, timers, widths and
// element counts. No browser, no network. Scenario scripts `require` this file and call boot(options).
'use strict';
const fs = require('fs');

function boot(opts) {
  const state = { created: {}, timers: [], frames: [], nextTimer: 1, widths: opts.widths || (() => 1200), copied: [] };
  class Node_ { }
  class Text extends Node_ {
    constructor(t) { super(); this.data = String(t); this.parentNode = null; }
    get textContent() { return this.data; }
  }
  const parseSel = (sel) => {
    const last = sel.trim().split(/\s+/).pop();
    const m = { tag: null, classes: [], attrs: [] };
    const re = /^([a-zA-Z0-9]+)|\.([\w-]+)|\[([\w-]+)(?:="([^"]*)")?\]|#([\w-]+)/g;
    let x;
    while ((x = re.exec(last))) {
      if (x[1]) m.tag = x[1]; else if (x[2]) m.classes.push(x[2]); else if (x[3]) m.attrs.push([x[3], x[4]]); else if (x[5]) m.attrs.push(['id', x[5]]);
    }
    return m;
  };
  const matches = (el, sel) => {
    const m = parseSel(sel);
    if (m.tag && el.tagName !== m.tag) return false;
    const cls = (el.attributes.class || '').split(/\s+/);
    if (!m.classes.every((c) => cls.includes(c))) return false;
    return m.attrs.every(([k, v]) => (k in el.attributes) && (v === undefined || el.attributes[k] === v));
  };
  class El extends Node_ {
    constructor(tag, ns) {
      super();
      state.created[tag] = (state.created[tag] || 0) + 1;
      this.tagName = tag; this.namespaceURI = ns || null; this.children = []; this.parentNode = null;
      this.attributes = {}; this.listeners = {}; this.style = { cssText: '' }; this.hidden = false; this.value = ''; this.disabled = false;
      const self = this;
      this.classList = {
        add(c) { const l = (self.attributes.class || '').split(/\s+/).filter(Boolean); if (!l.includes(c)) l.push(c); self.attributes.class = l.join(' '); },
        toggle(c, on) { const l = (self.attributes.class || '').split(/\s+/).filter(Boolean); const i = l.indexOf(c); const want = on === undefined ? i < 0 : on; if (want && i < 0) l.push(c); if (!want && i >= 0) l.splice(i, 1); self.attributes.class = l.join(' '); return want; },
        contains(c) { return (self.attributes.class || '').split(/\s+/).includes(c); }
      };
    }
    get className() { return this.attributes.class || ''; }
    set className(v) { this.attributes.class = v; }
    get firstChild() { return this.children[0] || null; }
    appendChild(c) { if (c.parentNode) c.parentNode.removeChild(c); c.parentNode = this; this.children.push(c); return c; }
    insertBefore(c, ref) { if (c.parentNode) c.parentNode.removeChild(c); const i = ref ? this.children.indexOf(ref) : -1; c.parentNode = this; if (i < 0) this.children.push(c); else this.children.splice(i, 0, c); return c; }
    removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); c.parentNode = null; return c; }
    replaceChild(n, o) { if (n.parentNode) n.parentNode.removeChild(n); const i = this.children.indexOf(o); this.children[i] = n; n.parentNode = this; o.parentNode = null; return o; }
    setAttribute(k, v) { this.attributes[k] = String(v); }
    getAttribute(k) { return k in this.attributes ? this.attributes[k] : null; }
    removeAttribute(k) { delete this.attributes[k]; }
    addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); }
    focus() { state.focused = this; }
    select() { this.selected = true; }
    getBoundingClientRect() { return { width: state.widths(this), height: 800 }; }
    querySelectorAll(sel) {
      const out = [];
      const walk = (e) => { for (const c of e.children) { if (c instanceof El) { if (matches(c, sel)) out.push(c); walk(c); } } };
      walk(this); return out;
    }
    querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
    get textContent() { return this.children.map((c) => c.textContent).join(' '); }
    set textContent(v) { for (const c of this.children) c.parentNode = null; this.children = []; if (v !== '' && v !== null) this.appendChild(new Text(v)); }
  }
  const body = new El('body');
  const ids = {};
  const get = (id) => { if (!ids[id]) { ids[id] = new El('div'); ids[id].attributes.id = id; body.appendChild(ids[id]); } return ids[id]; };
  const data = new El('script');
  data.textContent = typeof opts.bundle === 'string' ? opts.bundle : JSON.stringify(opts.bundle);
  ids.data = data;
  ids['ax-svgns'] = new El('div', 'http://www.w3.org/2000/svg');
  const doc = {
    getElementById: get,
    createElement: (t) => new El(t),
    createElementNS: (ns, t) => new El(t, ns),
    createTextNode: (t) => new Text(t),
    querySelectorAll: (sel) => body.querySelectorAll(sel),
    querySelector: (sel) => body.querySelector(sel),
    documentElement: new El('html'),
    body,
    execCommand: () => { if (opts.exec === 'throw') throw new Error('blocked'); return opts.exec === true; }
  };
  global.Node = Node_;
  global.document = doc;
  global.setTimeout = (f, ms) => { const id = state.nextTimer++; state.timers.push({ id, f, ms }); return id; };
  global.clearTimeout = (id) => { state.timers = state.timers.filter((t) => t.id !== id); };
  const win = {
    matchMedia: () => ({ matches: false }),
    location: { search: `?view=${opts.view || 'overview'}&run=${opts.run || 0}&theme=light` },
    scrollTo() { }, addEventListener(t, f) { (win.listeners[t] = win.listeners[t] || []).push(f); }, print() { },
    listeners: {}
  };
  if (opts.frames) win.requestAnimationFrame = (f) => { state.frames.push(f); return state.frames.length; };
  global.window = win;
  const clip = opts.clipboard;
  Object.defineProperty(global, 'navigator', { configurable: true, value: clip === 'none' ? {} : { clipboard: { writeText: (t) => { state.copied.push(t); return clip === 'reject' ? Promise.reject(new Error('denied')) : Promise.resolve(); } } } });
  (0, eval)(fs.readFileSync(opts.script, 'utf8'));

  const api = {
    state, get, win,
    text: (el) => el.textContent.replace(/\s+/g, ' ').trim(),
    all: (el, sel) => el.querySelectorAll(sel),
    click(el) { (el.listeners.click || []).forEach((f) => f({ target: el })); },
    input(el, v) { el.value = v; (el.listeners.input || []).forEach((f) => f({ target: el })); },
    change(el, v) { el.value = v; (el.listeners.change || []).forEach((f) => f({ target: el })); },
    runTimers() { const t = state.timers; state.timers = []; t.forEach((x) => x.f()); },
    runFrames() { const f = state.frames; state.frames = []; f.forEach((x) => x()); },
    fireResize() { (win.listeners.resize || []).forEach((f) => f()); },
    button: (el, label) => el.querySelectorAll('button').find((b) => b.textContent.replace(/\s+/g, ' ').trim().startsWith(label)) || null,
    cards: () => doc.querySelectorAll('article').length
  };
  return api;
}
module.exports = boot;
