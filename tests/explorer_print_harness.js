// Drives the Explorer's print preparation under the same tiny DOM stub: no browser, no network.
// usage: node explorer_print_harness.js <explorer.js> <bundle.json> <scenario>
// scenario: fresh | zero_matches | expanded_card | foothold | print_unavailable | cancelled
'use strict';
const fs = require('fs');
const [scriptPath, bundlePath, scenario] = process.argv.slice(2);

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
const docListeners = {}, winListeners = {};
global.document = {
  getElementById: get,
  createElement: (t) => new El(t),
  createElementNS: (ns, t) => new El(t, ns),
  createTextNode: (t) => new Text(t),
  querySelectorAll: () => [],
  querySelector: () => null,
  documentElement: new El('html'),
  body: new El('body'),
  execCommand: () => true,
  addEventListener(t, f) { (docListeners[t] = docListeners[t] || []).push(f); },
  removeEventListener() { }
};
let printCalls = 0;
let printTheme = null;
global.window = {
  matchMedia: () => ({ matches: false }),
  location: { search: `?view=${scenario === 'foothold' ? 'paths' : 'findings'}&run=0&theme=dark` },
  scrollTo() { },
  addEventListener(t, f) { (winListeners[t] = winListeners[t] || []).push(f); },
  removeEventListener() { },
  print() {
    printCalls++;
    printTheme = document.documentElement.getAttribute('data-theme');
    if (scenario === 'print_unavailable') throw new Error('no print');
  }
};
global.setTimeout = (f) => { f(); return 0; };
(0, eval)(fs.readFileSync(scriptPath, 'utf8'));

const text = (id) => get(id).textContent.replace(/\s+/g, ' ').trim();
const fire = (list, t) => (list[t] || []).forEach((f) => f({}));
const all = (el, tag) => el.querySelectorAll(tag);
const findingsView = () => get('view-findings');
const snap = () => {
  const cards = all(findingsView(), '.ax-card');
  return {
    cover: text('ax-cover'), coverHidden: get('ax-cover').hidden, findings: text('view-findings'), paths: text('view-paths'),
    theme: document.documentElement.getAttribute('data-theme'),
    expanded: cards.filter((card) => card.querySelector('.ax-card-btn').getAttribute('aria-expanded') === 'true')
      .map((card) => card.getAttribute('data-fid')),
    evidence: cards.flatMap((card) => all(card, '.ax-ev-table').map((table) => {
      const context = table.querySelector('.ax-ev-ctx');
      return [card.getAttribute('data-fid'), context.getAttribute('data-ctx2'), context.getAttribute('data-ctx')];
    }))
  };
};
const out = { scenario, initial: snap() };
const search = () => all(findingsView(), 'input')[0];
if (scenario === 'zero_matches' || scenario === 'cancelled') {
  const box = search(); box.value = 'zzz-no-such-finding';
  fire(box.listeners, 'input');
}
if (scenario === 'expanded_card') {
  const card = all(findingsView(), '.ax-card').pop();
  const btn = card.querySelector('.ax-card-btn');
  out.selectedFinding = card.getAttribute('data-fid');
  (btn.listeners.click || []).forEach((f) => f({ currentTarget: btn }));
}
if (scenario === 'foothold') {
  // Choose another hop's evidence in the open route, then narrow the list to the last kind of foothold.
  const pathButtons = (cls) => all(get('view-paths'), 'button').filter((b) => b.className.split(' ').includes(cls));
  const press = (btn) => btn.listeners.click.forEach((f) => f({ currentTarget: btn }));
  press(pathButtons('ax-tech').find((b) => b.getAttribute('aria-pressed') === 'false'));
  out.hopChosen = snap();
  press(pathButtons('foot').pop());
}
out.before = snap();
if (scenario === 'print_unavailable' || scenario === 'cancelled') {
  (get('ax-print').listeners.click || []).forEach((f) => f({}));
} else {
  fire(winListeners, 'beforeprint');
}
out.printing = snap();
out.printCalls = printCalls;
out.printTheme = printTheme;
if (scenario === 'cancelled') fire(docListeners, 'pointerdown');
else if (scenario !== 'print_unavailable') fire(winListeners, 'afterprint');
out.after = snap();
out.searchValueAfter = search() ? search().value : null;
process.stdout.write(JSON.stringify(out));
