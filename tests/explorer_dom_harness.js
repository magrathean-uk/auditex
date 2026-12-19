// Renders one Explorer view with a tiny DOM stub and prints its visible text as JSON. No browser, no network.
// usage: node explorer_dom_harness.js <explorer.js> <bundle.json> <view> <run index>
'use strict';
const fs = require('fs');
const [scriptPath, bundlePath, view, runIndex] = process.argv.slice(2);

class Node_ { }
class Text extends Node_ {
  constructor(t) { super(); this.data = String(t); this.parentNode = null; }
  get textContent() { return this.data; }
}
function selectorMatch(el, sel) {
  if (sel.startsWith('.')) return (el.attributes.class || '').split(/\s+/).includes(sel.slice(1));
  return el.tagName === sel;
}
class El extends Node_ {
  constructor(tag, ns) {
    super();
    this.tagName = tag; this.namespaceURI = ns || null; this.children = []; this.parentNode = null;
    this.attributes = {}; this.listeners = {}; this.style = { cssText: '' }; this.hidden = false; this.value = ''; this.disabled = false;
    const self = this;
    this.classList = {
      add(c) { const l = (self.attributes.class || '').split(/\s+/).filter(Boolean); if (!l.includes(c)) l.push(c); self.attributes.class = l.join(' '); },
      toggle(c, on) { const l = (self.attributes.class || '').split(/\s+/).filter(Boolean); const i = l.indexOf(c); const want = on === undefined ? i < 0 : on; if (want && i < 0) l.push(c); if (!want && i >= 0) l.splice(i, 1); self.attributes.class = l.join(' '); },
      contains(c) { return (self.attributes.class || '').split(/\s+/).includes(c); }
    };
  }
  get className() { return this.attributes.class || ''; }
  set className(v) { this.attributes.class = v; }
  get firstChild() { return this.children[0] || null; }
  appendChild(c) { if (c.parentNode) c.parentNode.removeChild(c); c.parentNode = this; this.children.push(c); return c; }
  removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); c.parentNode = null; return c; }
  replaceChild(n, o) { const i = this.children.indexOf(o); this.children[i] = n; n.parentNode = this; o.parentNode = null; return o; }
  setAttribute(k, v) { this.attributes[k] = String(v); }
  getAttribute(k) { return k in this.attributes ? this.attributes[k] : null; }
  removeAttribute(k) { delete this.attributes[k]; }
  addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); }
  focus() { }
  select() { }
  getBoundingClientRect() { return { width: 1200, height: 800 }; }
  querySelectorAll(sel) {
    const out = [];
    const walk = (e) => { for (const c of e.children) { if (c instanceof El) { if (selectorMatch(c, sel)) out.push(c); walk(c); } } };
    walk(this); return out;
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  get textContent() { return this.children.map((c) => c.textContent).join(' '); }
  set textContent(v) { this.children = []; if (v !== '' && v !== null) this.appendChild(new Text(v)); }
}

const data = new El('script');
data.textContent = fs.readFileSync(bundlePath, 'utf8');
const ids = {};
const get = (id) => ids[id] || (ids[id] = new El('div'));
ids.data = data;
ids['ax-svgns'] = new El('div', 'http://www.w3.org/2000/svg');
global.Node = Node_;
global.document = {
  getElementById: get,
  createElement: (t) => new El(t),
  createElementNS: (ns, t) => new El(t, ns),
  createTextNode: (t) => new Text(t),
  querySelectorAll: () => [],
  querySelector: () => null,
  documentElement: new El('html'),
  body: new El('body'),
  execCommand: () => true
};
global.window = {
  matchMedia: () => ({ matches: false }),
  location: { search: `?view=${view}&run=${runIndex}&theme=light` },
  scrollTo() { }, addEventListener() { }, print() { }
};
(0, eval)(fs.readFileSync(scriptPath, 'utf8'));

const out = {};
for (const id of ['ax-banners', 'ax-guarantees', 'ax-nav-meta', 'ax-run', 'view-' + view]) out[id] = get(id).textContent.replace(/\s+/g, ' ').trim();
process.stdout.write(JSON.stringify(out));
