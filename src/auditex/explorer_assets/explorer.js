/* Auditex run explorer. Vanilla JavaScript, no network access, no HTML parsing of
   data: every string from the run is set with textContent or setAttribute.
   Icons are path data from Lucide. Licence notices follow.

   Lucide: ISC License. Copyright (c) 2026 Lucide Icons and Contributors.
   Permission to use, copy, modify, and/or distribute this software for any purpose with or
   without fee is hereby granted, provided that the above copyright notice and this permission
   notice appear in all copies. THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL
   WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND
   FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR
   CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
   WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN
   CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

   Icons derived from Feather (check, chevron-down, arrow-right, clock, key, lock, log-in, moon,
   search, x and others): The MIT License. Copyright (c) 2013-present Cole Bemis.
   Permission is hereby granted, free of charge, to any person obtaining a copy of this software
   and associated documentation files (the "Software"), to deal in the Software without
   restriction, including without limitation the rights to use, copy, modify, merge, publish,
   distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the
   Software is furnished to do so, subject to the following conditions: The above copyright
   notice and this permission notice shall be included in all copies or substantial portions of
   the Software. THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
   IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
   PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
   LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
   OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
   DEALINGS IN THE SOFTWARE.

   Full text ships with Auditex: explorer_assets/LICENSE-lucide.txt. */
(function () {
  'use strict';

  // If the run data or the first draw fails, say so on the page and point to the files that hold the same evidence,
  // instead of leaving a blank page. Only the error's name is shown: its message can quote run data.
  function startFailed(err) {
    var loading = document.getElementById('ax-loading');
    if (loading) loading.hidden = true;
    var main = document.getElementById('ax-main');
    if (!main) return;
    var box = document.createElement('section');
    box.setAttribute('role', 'alert');
    box.setAttribute('class', 'ax-empty');
    var title = document.createElement('strong');
    title.textContent = 'This explorer could not open the run data';
    var text = document.createElement('p');
    text.textContent = 'The same evidence is in the run folder: findings/findings.json and reports/report-pack.json. To rebuild this page, run auditex report explorer on the run folder. (Cause: ' + String(err && err.name || 'unknown error') + '.)';
    box.appendChild(title);
    box.appendChild(text);
    main.insertBefore(box, main.firstChild);
  }
  var RAW;
  try { RAW = JSON.parse(document.getElementById('data').textContent); } catch (e) { startFailed(e); return; }
  var SVGNS = document.getElementById('ax-svgns').namespaceURI;
  var DOC = document.documentElement;
  var ROOT = document.getElementById('ax-root');
  var MAIN = document.getElementById('ax-main');
  var RUNS = RAW.runs || [];
  var SEVS = ['critical', 'high', 'medium', 'low', 'info', 'unknown'];
  var SEV_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info', clean: 'Clean', unknown: 'Unknown' };
  var SEV_LEVEL = { critical: 4, high: 3, medium: 2, low: 1, info: 0, clean: 0, unknown: 0 };
  var VIEW_TITLE = { overview: 'Overview', findings: 'Findings', paths: 'Attack paths', detection: 'Detection', baselines: 'Baselines', access: 'Access', compare: 'Compare' };
  var VIEWS = ['overview', 'findings', 'paths', 'detection', 'baselines', 'access', 'compare'];
  var FW_ORDER = ['cis_m365_v8', 'cis_m365_v7', 'cisa_scuba', 'ms_secure_score', 'ms_zero_trust', 'mcsb', 'cyber_essentials', 'nist_800_53', 'iso_27001', 'mitre_attack', 'soc2', 'nis2', 'dora', 'google_workspace_baseline', 'cis_m365_v3'];
  var FW_LABEL = { cis_m365_v8: 'CIS M365 v8', cis_m365_v7: 'CIS M365 v7', cisa_scuba: 'CISA SCuBA', ms_secure_score: 'Secure Score', ms_zero_trust: 'Zero Trust', mcsb: 'MCSB', cyber_essentials: 'Cyber Essentials', nist_800_53: 'NIST 800-53', iso_27001: 'ISO 27001', mitre_attack: 'MITRE ATT&CK', soc2: 'SOC 2', nis2: 'NIS2', dora: 'DORA', google_workspace_baseline: 'Google Workspace', cis_m365_v3: 'CIS M365 v3 (legacy)' };
  var NODE_LABEL = { user: 'User', guest: 'Guest', group: 'Group', service_principal: 'Enterprise app', application: 'Application', directory_role: 'Directory role', graph_permission: 'Graph permission', entry: 'Entry', principal: 'Principal' };
  var NODE_ICON = { user: 'user', guest: 'guest', group: 'users', service_principal: 'app-window', application: 'app-window', directory_role: 'shield', graph_permission: 'key-round', entry: 'log-in', principal: 'users' };

  var ICONS = {
    'shield-check': [['path', { d: 'M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z' }], ['path', { d: 'm9 12 2 2 4-4' }]],
    'eye-off': [['path', { d: 'M10.7 5.1A10.7 10.7 0 0 1 22 12a10.8 10.8 0 0 1-1.4 2.5' }], ['path', { d: 'M14.1 14.2a3 3 0 0 1-4.2-4.2' }], ['path', { d: 'M17.5 17.5A10.8 10.8 0 0 1 2 12a10.8 10.8 0 0 1 4.5-5.2' }], ['path', { d: 'm2 2 20 20' }]],
    'file-check': [['path', { d: 'M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z' }], ['path', { d: 'M14 2v4a2 2 0 0 0 2 2h4' }], ['path', { d: 'm9 15 2 2 4-4' }]],
    'file': [['path', { d: 'M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z' }], ['path', { d: 'M14 2v4a2 2 0 0 0 2 2h4' }]],
    check: [['path', { d: 'M20 6 9 17l-5-5' }]],
    x: [['path', { d: 'M18 6 6 18M6 6l12 12' }]],
    lock: [['rect', { width: '18', height: '11', x: '3', y: '11' }], ['path', { d: 'M7 11V7a5 5 0 0 1 10 0v4' }]],
    sun: [['circle', { cx: '12', cy: '12', r: '4' }], ['path', { d: 'M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M6.3 17.7l-1.4 1.4M19.1 4.9l-1.4 1.4' }]],
    moon: [['path', { d: 'M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z' }]],
    printer: [['path', { d: 'M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2' }], ['path', { d: 'M6 9V3h12v6' }], ['rect', { x: '6', y: '14', width: '12', height: '8' }]],
    search: [['circle', { cx: '11', cy: '11', r: '8' }], ['path', { d: 'm21 21-4.3-4.3' }]],
    'chevron-down': [['path', { d: 'm6 9 6 6 6-6' }]],
    'arrow-right': [['path', { d: 'M5 12h14M12 5l7 7-7 7' }]],
    copy: [['rect', { width: '14', height: '14', x: '8', y: '8' }], ['path', { d: 'M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2' }]],
    user: [['path', { d: 'M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2' }], ['circle', { cx: '12', cy: '7', r: '4' }]],
    guest: [['path', { d: 'M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2' }], ['circle', { cx: '12', cy: '7', r: '4', 'stroke-dasharray': '3 2' }]],
    users: [['path', { d: 'M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2' }], ['circle', { cx: '9', cy: '7', r: '4' }], ['path', { d: 'M22 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75' }]],
    'app-window': [['rect', { x: '2', y: '4', width: '20', height: '16' }], ['path', { d: 'M2 8h20M6 4v4M10 4v4' }]],
    shield: [['path', { d: 'M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z' }]],
    'key-round': [['path', { d: 'M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z' }], ['circle', { cx: '16.5', cy: '7.5', r: '.5' }]],
    'log-in': [['path', { d: 'M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4' }], ['path', { d: 'm10 17 5-5-5-5M15 12H3' }]],
    scissors: [['circle', { cx: '6', cy: '6', r: '3' }], ['path', { d: 'M8.12 8.12 12 12M20 4 8.12 15.88' }], ['circle', { cx: '6', cy: '18', r: '3' }], ['path', { d: 'M14.8 14.8 20 20' }]],
    'circle-help': [['circle', { cx: '12', cy: '12', r: '9' }], ['path', { d: 'M9.1 9a3 3 0 0 1 5.8 1c0 2-3 3-3 3' }], ['path', { d: 'M12 17h.01' }]],
    'flask-conical': [['path', { d: 'M10 2v7.5a2 2 0 0 1-.2.9L4.7 20.6a1 1 0 0 0 .9 1.4h12.8a1 1 0 0 0 .9-1.4l-5.1-10.2a2 2 0 0 1-.2-.9V2' }], ['path', { d: 'M8.5 2h7M7 16h10' }]],
    clock: [['circle', { cx: '12', cy: '12', r: '9', 'stroke-dasharray': '4 2' }], ['path', { d: 'M12 7v5l3 2' }]],
    half: [['circle', { cx: '12', cy: '12', r: '8' }], ['path', { d: 'M12 4a8 8 0 0 0 0 16z', fill: 'currentColor' }]],
    dash: [['path', { d: 'M5 12h14' }]],
    ne: [['path', { d: 'M5 9h14M5 15h14M18 4 6 20' }]],
    arrowhead: [['path', { d: 'M1 1l5 4-5 4' }]]
  };

  var STATUS = {
    pass: ['check', 'ok', 'Pass'], on: ['check', 'ok', 'On'], verified: ['check', 'ok', 'Verified'], agree: ['check', 'ok', 'Agrees'], supported: ['check', 'ok', 'Evidence'], no: ['check', 'ok', 'No'],
    fail: ['x', 'bad', 'Fail'], off: ['x', 'bad', 'Off'], yes: ['x', 'bad', 'Yes'], added: ['x', 'bad', 'New'],
    accepted: ['half', 'warn', 'Accepted risk'], partial: ['half', 'warn', 'Mixed proof'], unresolved: ['x', 'warn', 'Unresolved reference'], missing: ['circle-help', 'muted', 'No proof recorded', true],
    disagree: ['ne', 'warn', 'Disagrees'],
    not_assessed: ['circle-help', 'muted', 'Not assessed', true], not_verified: ['circle-help', 'muted', 'Not verified', true], unknown: ['circle-help', 'muted', 'Not verified', true],
    not_selected: ['dash', 'muted', 'Not selected', true], open: ['dash', 'ink', 'Open']
  };

  var media = function (q) { try { return window.matchMedia && window.matchMedia(q).matches; } catch (e) { return false; } };
  var params = (function () { try { return new URLSearchParams(window.location.search); } catch (e) { return null; } })();
  var param = function (k) { return params ? params.get(k) : null; };

  var startRun = Number(param('run'));
  var S = {
    run: Number.isInteger(startRun) && startRun >= 0 && startRun < RUNS.length && param('run') !== null ? startRun : (RAW.default_run || 0),
    view: VIEWS.indexOf(param('view')) >= 0 ? param('view') : 'overview',
    theme: param('theme') === 'dark' || param('theme') === 'light' ? param('theme') : (media('(prefers-color-scheme: dark)') ? 'dark' : 'light'),
    q: '', sev: [], area: '', fw: '', status: '', limit: 20, open: null, sort: 'severity', dir: 1, openPaths: {}, hop: {}, foot: '', fwOpen: {},
    printing: false, narrow: false, inlineDetails: false, justOpened: null, back: null, focusFid: null
  };

  // ------------------------------------------------------------------ DOM helpers
  function add(el, kids) {
    for (var i = 0; i < kids.length; i++) {
      var c = kids[i];
      if (c === null || c === undefined || c === false) continue;
      if (Array.isArray(c)) { add(el, c); continue; }
      el.appendChild(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return el;
  }
  function setProps(el, p) {
    if (!p) return el;
    Object.keys(p).forEach(function (k) {
      var v = p[k];
      if (v === null || v === undefined || v === false) return;
      if (k === 'class') el.setAttribute('class', v);
      else if (k === 'text') el.textContent = String(v);
      else if (k === 'style') el.style.cssText = v;
      else if (k.slice(0, 2) === 'on' && typeof v === 'function') el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? '' : String(v));
    });
    return el;
  }
  function h(tag, p) { return add(setProps(document.createElement(tag), p), Array.prototype.slice.call(arguments, 2)); }
  function s(tag, p) { return add(setProps(document.createElementNS(SVGNS, tag), p), Array.prototype.slice.call(arguments, 2)); }
  function icon(name, size, extra) {
    var o = extra || {};
    var el = s('svg', { 'aria-hidden': 'true', focusable: 'false', width: String(size || 16), height: String(size || 16), viewBox: name === 'arrowhead' ? '0 0 10 10' : '0 0 24 24', fill: 'none', stroke: o.stroke || 'currentColor', 'stroke-width': String(o.sw || 1.5), 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'class': o.cls || null, style: o.style || null });
    (ICONS[name] || []).forEach(function (part) { el.appendChild(s(part[0], part[1])); });
    return el;
  }
  function bp(tag, cls, p) {
    var el = h(tag, Object.assign({}, p || {}, { 'class': 'blueprint' + (cls ? ' ' + cls : '') }));
    return add(el, Array.prototype.slice.call(arguments, 3));
  }
  function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); return el; }
  function plural(n, one, many) { return n + ' ' + (n === 1 ? one : (many || one + 's')); }
  function fmtNum(v) { return v === null || v === undefined || v === '' ? '—' : String(v); }
  function pct(n, d) { return d ? (100 * n / d).toFixed(2) + '%' : '0%'; }
  // One denominator for collector coverage everywhere: verified of the selected collectors, then what was not selected.
  function selectedOf(cov) { return typeof cov.selected === 'number' ? cov.selected : cov.all; }
  function scopeText(cov) {
    var sel = selectedOf(cov), none = Math.max(0, (cov.all || 0) - sel);
    return (cov.verified || 0) + ' of ' + sel + ' selected collectors verified' + (none ? '; ' + none + ' of ' + cov.all + ' not selected' : '');
  }
  // The detection score is the share enabled among signals with evidence; say so with the known denominator.
  function detKnown(det) { return det && typeof det.known === 'number' ? det.known : ((det && det.counts) ? det.counts.on + det.counts.off : 0); }
  function detText(det) { return det ? (det.summary || det.note || '') : ''; }

  // ------------------------------------------------------------------ components
  function sevBadge(sev, lg) {
    var key = SEV_LABEL[sev] ? sev : 'info';
    var lvl = SEV_LEVEL[key];
    var unit = lg ? 3 : 2;
    var bars = h('span', { 'class': 'bars', 'aria-hidden': 'true' });
    for (var i = 0; i < 4; i++) bars.appendChild(h('i', { 'class': i < lvl ? 'on' : null, style: 'height:' + ((i + 2) * unit) + 'px' }));
    return h('span', { 'class': 'ax-sev sev-' + key + (lg ? ' lg' : '') }, bars, h('span', { text: SEV_LABEL[key] }));
  }
  function pill(status, label) {
    var m = STATUS[status] || STATUS.not_assessed;
    return h('span', { 'class': 'ax-pill pc-' + m[1] + (m[3] ? ' dashed' : '') }, icon(m[0], 13, { sw: 2 }), h('span', { text: label || m[2] }));
  }
  function proofMark(f) {
    var state = f.proof || 'missing';
    if (state !== 'supported' || S.printing) return pill(state);
    return h('span', { 'class': 'ax-pill pc-ok', title: 'Evidence: every reference resolves to a record in this run' }, icon('check', 14, { sw: 2 }), h('span', { 'class': 'ax-sr', text: STATUS.supported[2] }));
  }
  function fwTag(label, code) { return h('span', { 'class': 'ax-fwtag' }, h('span', { 'class': 'k', text: label }), h('span', { 'class': 'v', text: code })); }
  function statTile(label, value, sub, tone) {
    return bp('div', 'ax-tile', null,
      h('span', { 'class': 'lab', text: label }), h('span', { 'class': 'val' }, h('span', { 'class': 'v' + (tone ? ' ' + tone : ''), text: value })),
      sub ? h('span', { 'class': 'sub', text: sub }) : null);
  }
  function meter(verified, total, okLabel, gapLabel) {
    var gap = Math.max(0, total - verified);
    var bar = h('div', { 'class': 'ax-meter-bar', role: 'img', 'aria-label': verified + ' of ' + total + ' ' + okLabel });
    if (!total) bar.appendChild(h('span', { 'class': 'gap', style: 'flex:1' }));
    else if (total <= 40) for (var i = 0; i < total; i++) bar.appendChild(h('span', { 'class': i < verified ? null : 'gap', style: 'flex:1' }));
    else { if (verified) bar.appendChild(h('span', { style: 'flex:' + verified })); if (gap) bar.appendChild(h('span', { 'class': 'gap', style: 'flex:' + gap })); }
    return h('div', { 'class': 'ax-meter' }, bar,
      h('div', { 'class': 'ax-meter-legend' },
        h('span', null, h('span', { 'class': 'ax-sw', 'aria-hidden': 'true' }), h('strong', { text: String(verified) }), ' ' + okLabel),
        gap ? h('span', null, h('span', { 'class': 'ax-sw gap', 'aria-hidden': 'true' }), h('strong', { text: String(gap) }), ' ' + gapLabel) : null));
  }
  // Width a flex row table needs before its heading row can sit above its cells: bases, gaps and padding of both sides.
  function tableNeed(bases, gap, pad) { return bases.reduce(function (a, b) { return a + b; }, 0) + gap * (bases.length - 1) + 2 * pad + 2; }
  // A fold holds what explains a figure, never the only sign of a gap: that stays on the page as a word or a count.
  // On paper nothing can be opened, so every fold is printed open.
  function fold(label, cls) {
    return add(h('details', { 'class': 'ax-fold' + (cls ? ' ' + cls : ''), open: S.printing }, h('summary', null, h('span', { text: label }), icon('chevron-down', 14, { cls: 'ax-chev' }))), Array.prototype.slice.call(arguments, 2));
  }
  function about(text, label) {
    var parts = [].concat(text || []).filter(Boolean);
    return parts.length ? fold(label, 'ax-about', parts.map(function (t) { return h('p', { 'class': 'ax-sub', text: t }); })) : null;
  }
  function vhead(id, title, sub) {
    return h('div', { 'class': 'ax-vhead' }, h('h1', { id: id, 'class': 'ax-h1', text: title }), about(sub, 'About this page'));
  }
  function emptyFrame(pillStatus, pillLabel, title, text, extra) {
    return bp('div', 'dashed ax-empty', null, pillStatus ? pill(pillStatus, pillLabel) : null, h('strong', { text: title }), text ? h('p', { text: text }) : null, extra || null);
  }
  // A limit on what the page below shows: one line, always visible.
  function notice(pillStatus, pillLabel, title, text) {
    return h('div', { 'class': 'ax-notice' }, pill(pillStatus, pillLabel), h('strong', { text: title }), h('span', { text: text }));
  }
  function fmtValue(v) { return v === null ? 'null' : typeof v === 'object' ? JSON.stringify(v) : String(v); }
  // Calls done() only once a copy is confirmed; fail() otherwise, so the page never claims a copy that did not happen.
  function copyText(text, done, fail) {
    var failed = function () { if (fail) fail(); };
    var fallback = function () {
      var ok = false;
      var ta = h('textarea', { 'aria-hidden': 'true', style: 'position:fixed;left:-9999px;top:0' });
      try {
        ta.value = text; document.body.appendChild(ta); ta.select();
        ok = document.execCommand('copy') === true;
      } catch (e) { ok = false; }
      try { if (ta.parentNode) ta.parentNode.removeChild(ta); } catch (e) { /* already gone */ }
      if (ok) done(); else failed();
    };
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, fallback);
      else fallback();
    } catch (e) { fallback(); }
  }
  function evidenceBlock(artifact, key, collector, heading) {
    var record = (R().evidence || {})[artifact + '#' + key];
    var label = h('span', { 'aria-live': 'polite', text: 'Copy record' });
    var timer = null;
    var btn = h('button', { type: 'button', 'class': 'btn btn-secondary ax-copy', 'data-noprint': '', 'aria-label': 'Copy evidence record JSON for ' + key, disabled: record ? null : true }, icon('copy', 14), label);
    var manual = null;
    btn.addEventListener('click', function () {
      var json = JSON.stringify({ source_file: artifact, record_key: key, record: record }, null, 2);
      copyText(json, function () {
        label.textContent = 'Copied';
        clearTimeout(timer); timer = setTimeout(function () { label.textContent = 'Copy record'; }, 1600);
      }, function () {
        // Nothing reached the clipboard: say so and leave the record selected in a box for a manual copy.
        label.textContent = 'Not copied';
        clearTimeout(timer); timer = setTimeout(function () { label.textContent = 'Copy record'; }, 4000);
        if (!manual) {
          manual = h('textarea', { 'class': 'input ax-ev-manual', readonly: true, rows: '6', 'data-noprint': '', 'aria-label': 'Evidence record JSON for ' + key + ', select and copy it by hand' });
          manual.value = json;
          figure.appendChild(manual);
        }
        try { manual.focus(); manual.select(); } catch (e) { /* selection unavailable */ }
      });
    });
    var table = h('div', { role: 'table', 'aria-label': 'Evidence record ' + key, 'class': 'ax-col ax-ev-table' },
      // Drawn on paper only (print CSS): repeats above the rows when a long record continues on the next page.
      h('div', { 'class': 'ax-ev-ctx', 'aria-hidden': 'true', 'data-ctx': 'Continued · ' + key, 'data-ctx2': artifact }));
    if (record && typeof record === 'object') {
      Object.keys(record).forEach(function (k) {
        table.appendChild(h('div', { role: 'row', 'class': 'ax-ev-row' }, h('span', { role: 'rowheader', text: k }), h('span', { role: 'cell', text: fmtValue(record[k]) })));
      });
    } else {
      table.appendChild(h('div', { role: 'row', 'class': 'ax-ev-row' }, h('span', { role: 'rowheader', text: 'record' }), h('span', { role: 'cell', text: 'Not embedded in this page. Open ' + artifact + ' in the run folder.' })));
    }
    var figure = bp('figure', 'ax-ev', null,
      h('figcaption', null,
        h('span', { 'class': 'ax-col', style: 'gap:3px;min-width:0;flex:1 1 220px' },
          h('span', { 'class': 'ax-ev-k' }, icon('file-check', 13), h('span', { text: heading || ('Evidence record · ' + (collector || '')) })),
          h('span', { 'class': 'ax-mono ax-break', style: 'font-size:var(--fs-caption)', text: artifact }),
          h('span', { 'class': 'ax-mono ax-break ax-muted', style: 'font-size:var(--fs-caption)', text: 'record key · ' + key })),
        btn),
      table);
    return figure;
  }

  // ------------------------------------------------------------------ run model
  function ordinalOf(f) { return typeof f.ordinal === 'number' ? f.ordinal : (parseInt(String(f.n || '').replace(/\D/g, ''), 10) || 0); }
  function fwRank(k) { var i = FW_ORDER.indexOf(k); return i < 0 ? 999 : i; }
  var cache = {};
  function tagsOf(f) {
    if (f._tags) return f._tags;
    var tags = [];
    var fm = f.framework_mappings || {};
    Object.keys(fm).forEach(function (k) { (fm[k] || []).forEach(function (id) { tags.push({ fw: k, label: FW_LABEL[k] || k, id: String(id) }); }); });
    tags.sort(function (a, b) { return fwRank(a.fw) - fwRank(b.fw) || (a.fw < b.fw ? -1 : a.fw > b.fw ? 1 : 0) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0); });
    return (f._tags = tags);
  }
  function hayOf(f) {
    if (f._hay === undefined) f._hay = [f.title, f.id, f.object, f.rule_id, f.area_label, f.n, (f.affected_objects || []).join(' '), tagsOf(f).map(function (t) { return t.id; }).join(' ')].join(' ').toLowerCase();
    return f._hay;
  }
  function R() { return RUNS[S.run] || {}; }
  function M() {
    if (cache[S.run]) return cache[S.run];
    var r = R();
    var findings = r.findings || [];
    var fwKeys = {};
    // Only the framework keys are needed to open a view; each finding's tags and search text are built on first use.
    findings.forEach(function (f) {
      var fm = f.framework_mappings || {};
      Object.keys(fm).forEach(function (k) { if ((fm[k] || []).length) fwKeys[k] = true; });
    });
    var areaCounts = {};
    var openByArea = {};
    findings.forEach(function (f) { areaCounts[f.area] = (areaCounts[f.area] || 0) + 1; if (f.status === 'open') openByArea[f.area] = (openByArea[f.area] || 0) + 1; });
    var areaOrder = Object.keys(areaCounts).sort(function (a, b) { return areaCounts[b] - areaCounts[a] || (a < b ? -1 : 1); });
    var labelOf = {}; findings.forEach(function (f) { labelOf[f.area] = f.area_label; });
    var fws = FW_ORDER.filter(function (k) { return fwKeys[k]; }).concat(Object.keys(fwKeys).filter(function (k) { return FW_ORDER.indexOf(k) < 0; }).sort());
    var m = {
      findings: findings,
      areas: areaOrder.map(function (k) { return { key: k, label: labelOf[k], count: areaCounts[k], open: openByArea[k] || 0 }; }),
      fwOptions: fws.map(function (k) { return { value: k, label: FW_LABEL[k] || k }; }),
      fwKeys: fwKeys,
      supported: findings.filter(function (f) { return f.proof === 'supported'; }).length,
      proofCount: function (state) { return findings.filter(function (f) { return (f.proof || 'missing') === state; }).length; },
      routes: (r.attack_paths || []).filter(function (p) { return p.kind !== 'sequence'; }),
      sequences: (r.attack_paths || []).filter(function (p) { return p.kind === 'sequence'; })
    };
    cache[S.run] = m;
    return m;
  }

  // Proof, as recorded: a finding with no proof row is 'missing', never counted as supported.
  var PROOF_RANK = { supported: 0, partial: 1, unresolved: 2, missing: 3 };
  function proofRank(f) { var k = f.proof || 'missing'; return PROOF_RANK[k] === undefined ? 3 : PROOF_RANK[k]; }
  function proofBreakdown(m) {
    var parts = [[m.proofCount('partial'), 'mixed'], [m.proofCount('unresolved'), 'unresolved'], [m.proofCount('missing'), 'no proof recorded']]
      .filter(function (p) { return p[0]; }).map(function (p) { return p[0] + ' ' + p[1]; });
    return parts.length ? parts.join(', ') : 'none without full proof';
  }
  function findingsUnavailable(r) { return r.findings_source === 'missing' || r.findings_source === 'unreadable'; }
  function findingsLostText(r) { return 'The findings source is ' + r.findings_source + ', so no finding count is known.'; }
  function writeState(r) { var w = (r.data_handling || {}).write_actions; return w === true ? 'wrote' : w === false ? 'none' : 'unrecorded'; }
  function contentState(r) {
    var dh = r.data_handling || {}, pa = dh.provider_assertions || {};
    var c = dh.content_reads !== undefined && dh.content_reads !== null ? dh.content_reads : pa.body_or_file_content_reads;
    return c === true ? 'read' : c === false ? 'none' : 'unrecorded';
  }
  // Run integrity rests on the run's own bundle-hashes.json (the pack's checksums.sha256 is a different check).
  function integrityNote(r) {
    var i = r.integrity || {};
    if (!i.status || i.status === 'absent') return 'run integrity unavailable: no bundle-hashes.json recorded';
    var cov = i.checked_count !== undefined && i.checked_count !== null ? ' (' + i.checked_count + ' artifacts listed)' : '';
    return 'run integrity ' + i.status + ' against bundle-hashes.json' + cov;
  }
  function contractState(r) { return r.contract_state || (r.contract_valid ? 'valid' : 'invalid'); }

  // ------------------------------------------------------------------ chrome
  function renderChrome() {
    var r = R(), m = M(), meta = r.meta || {}, cov = r.coverage || { verified: 0, all: 0 };
    document.getElementById('ax-tenant-name').textContent = meta.display_name || r.tenant || 'Run';
    var sub = [meta.domain, meta.users !== null && meta.users !== undefined ? plural(meta.users, 'user') : null].filter(Boolean).join(' · ');
    document.getElementById('ax-tenant-sub').textContent = sub;

    var sel = clear(document.getElementById('ax-run'));
    RUNS.forEach(function (run, i) {
      sel.appendChild(h('option', { value: String(i), text: (run.run_id || run.run_name) + ' · created ' + run.collected_label }));
    });
    sel.value = String(S.run);
    // One run has nothing to choose: compact metadata replaces the wide disabled selector. Several runs keep the selector.
    var many = RUNS.length > 1;
    sel.disabled = !many;
    document.getElementById('ax-run-label').hidden = !many;
    var one = document.getElementById('ax-run-one');
    one.hidden = many;
    one.textContent = many ? '' : 'Run ' + (r.run_id || r.run_name || 'not recorded') + (r.collected_label ? ' · created ' + r.collected_label : '');

    var tb = clear(document.getElementById('ax-theme'));
    tb.setAttribute('aria-label', S.theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme');
    tb.appendChild(icon(S.theme === 'dark' ? 'sun' : 'moon', 16));
    var pb = clear(document.getElementById('ax-print'));
    add(pb, [icon('printer', 15), 'Print (private)']);
    pb.setAttribute('title', 'Prints the whole selected run for you, unmasked and not for sharing. To deliver to a customer, use auditex report customer-pack.');

    var dh = r.data_handling || {}, pa = dh.provider_assertions || {};
    var content = dh.content_reads !== undefined && dh.content_reads !== null ? dh.content_reads : pa.body_or_file_content_reads;
    // One line for every page: the short fact, with the full sentence as its title. What limits a fact stays in the text.
    var g = clear(document.getElementById('ax-guarantees'));
    var declared = dh.observed ? '' : ' (declared)', basis = dh.observed ? '' : ' (declared, not observed)';
    var item = function (ic, tone, text, full) { return h('li', { 'class': tone ? 'pc-' + tone : null, title: full || null }, icon(ic, 14, { sw: 2 }), h('span', { text: text })); };
    // Nothing was written, but a run that is not recorded as read-only is not called so; its tooltip gives the recorded reason.
    var ws = writeState(r), doubt = ws === 'none' && dh.read_only === false;
    g.appendChild(ws === 'wrote' ? item('x', 'bad', 'Wrote to the tenant') : doubt ? item('circle-help', 'warn', 'Read-only not confirmed', 'No write was recorded, but ' + (dh.refused_calls ? 'a call was refused' : dh.log_incomplete ? 'the audit log could not be read in full' : 'the run does not state that it was read-only') + '.')
      : ws === 'none' ? item('lock', 'ok', 'No writes' + declared, 'Wrote nothing to the tenant' + basis) : item('circle-help', 'muted', 'Write activity not recorded'));
    g.appendChild(content === false ? item('eye-off', 'ok', 'No content read' + declared, 'Read no mail bodies or file contents' + basis) : content ? item('x', 'bad', 'Read mail bodies or file contents') : item('circle-help', 'muted', 'Content reads not recorded'));
    var full = m.findings.length > 0 && m.supported === m.findings.length;
    g.appendChild(findingsUnavailable(r) ? item('circle-help', 'warn', 'Findings source ' + r.findings_source + ': no proof can be counted')
      : m.findings.length ? item(full ? 'file-check' : 'half', full ? 'ok' : 'warn', 'Proof ' + m.supported + '/' + m.findings.length + (full ? '' : ' (' + proofBreakdown(m) + ')'), m.supported + ' of ' + m.findings.length + ' findings cite a full evidence record')
        : item('circle-help', 'muted', 'No findings recorded, so no proof to count'));
    var cs = contractState(r);
    g.appendChild(cs === 'valid' ? item('check', 'ok', 'Contract valid', 'The bundle passes its schema checks') : cs === 'invalid' ? item('x', 'bad', 'Bundle contract invalid') : item('circle-help', 'muted', 'Bundle contract not recorded'));
    var picked = selectedOf(cov), left = Math.max(0, (cov.all || 0) - picked), whole = cov.verified === picked && !left;
    var told = (r.banners || []).some(function (b) { return b.kind === 'partial'; });
    g.appendChild(item(whole ? 'check' : 'half', whole ? 'ok' : told ? 'muted' : 'warn', 'Collectors ' + cov.verified + '/' + picked + (left ? ', ' + left + ' not selected' : ''), scopeText(cov)));

    // An integrity notice says that the page may not show what the run produced: it is never folded.
    var bw = clear(document.getElementById('ax-banners'));
    (r.banners || []).forEach(function (b) {
      var kindLabel = { integrity: 'Integrity notice', synthetic: 'Synthetic data', partial: 'Limited coverage' }[b.kind] || 'Notice';
      var mark = icon(b.kind === 'synthetic' ? 'flask-conical' : b.kind === 'integrity' ? 'x' : 'circle-help', 16, { sw: 2 });
      var name = [mark, h('span', { 'class': 'ax-sr', text: kindLabel + ': ' }), h('strong', { 'class': 'ax-banner-title', text: b.title })];
      bw.appendChild(b.kind === 'integrity'
        ? h('div', { 'class': 'ax-banner kind-integrity', role: 'alert', 'data-kind': b.kind }, name, h('span', { 'class': 'ax-banner-copy', text: b.text }))
        : h('details', { 'class': 'ax-banner kind-' + b.kind, 'data-kind': b.kind, open: S.printing }, h('summary', null, name, icon('chevron-down', 14, { cls: 'ax-chev' })), h('p', { 'class': 'ax-banner-copy', text: b.text })));
    });

    var det = r.detection;
    var counts = {
      overview: '', findings: findingsUnavailable(r) ? '—' : String(m.findings.length), paths: m.routes.length || (r.route_evaluation && (r.route_evaluation.state === 'evaluated_empty')) ? String(m.routes.length) : '—',
      detection: det && detKnown(det) ? det.counts.on + '/' + detKnown(det) : '—',
      baselines: r.baselines && r.baselines.frameworks && r.baselines.frameworks.length ? String(r.baselines.frameworks.length) : '—',
      access: cov.verified + '/' + selectedOf(cov), compare: RAW.compare ? RUNS.length + ' runs' : '—'
    };
    Array.prototype.forEach.call(document.querySelectorAll('#ax-nav button[data-view]'), function (b) {
      var v = b.getAttribute('data-view');
      b.querySelector('.ax-c').textContent = counts[v];
      if (v === S.view) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current');
    });
    var dl = clear(document.getElementById('ax-nav-meta'));
    [['Run ID', r.run_id || 'Not recorded', true], ['Folder', r.run_name, true], ['Run created', r.collected_label], ['Mode', r.mode_label], ['Platform', r.platform_label + ' · ' + (RAW.generator || 'Auditex')]].forEach(function (row) {
      dl.appendChild(h('div', null, h('dt', { text: row[0] }), h('dd', { 'class': row[2] ? 'mono' : null, text: row[1] || '—' })));
    });
    document.getElementById('ax-footer-version').textContent = 'This file works offline.';
  }

  // ------------------------------------------------------------------ navigation
  function go(view, extra) {
    if (extra) Object.keys(extra).forEach(function (k) { S[k] = extra[k]; });
    if (!extra || !('back' in extra)) S.back = null;
    S.view = view;
    renderAll(true);
    var target = S.focusFid ? findingElement(S.focusFid) : null;
    S.focusFid = null;
    try { if (target) target.scrollIntoView({ block: 'center' }); else window.scrollTo(0, 0); } catch (e) { /* ignore */ }
    try { MAIN.focus({ preventScroll: true }); } catch (e) { MAIN.focus(); }
  }
  function findingElement(id) {
    var cards = document.querySelectorAll('[data-fid]');
    for (var i = 0; i < cards.length; i++) if (cards[i].getAttribute('data-fid') === id) return cards[i];
    return null;
  }
  function clearFilters() { S.q = ''; S.sev = []; S.area = ''; S.fw = ''; S.status = ''; S.limit = 20; }

  // ------------------------------------------------------------------ overview
  function viewOverview(sec) {
    var r = R(), m = M(), risk = r.risk || {}, cov = r.coverage || { verified: 0, all: 0 }, counts = r.counts || {};
    var bands = RAW.risk_bands || [];
    var hasScore = typeof risk.score === 'number' && Number.isFinite(risk.score);
    var score = hasScore ? risk.score : null;
    var lost = findingsUnavailable(r), total = m.findings.length, det = r.detection;
    // The open distribution counts open findings only; accepted risks are listed beside it, never inside it.
    var openCounts = r.open_counts || counts, acceptedCounts = r.accepted_counts || {};
    var figs = h('ul', { 'class': 'ax-figs', 'aria-label': 'Open findings by severity' });
    if (lost) figs.appendChild(h('li', { 'class': 'ax-fig' }, h('span', { 'class': 'v' }, '—'), h('span', { 'class': 'l', text: findingsLostText(r) })));
    else SEVS.forEach(function (k) {
      var n = openCounts[k] || 0;
      if ((k === 'unknown' || k === 'info') && !n) return;
      figs.appendChild(h('li', { 'class': 'ax-fig' + (n ? ' sev-' + k : ' none') },
        h('button', { type: 'button', disabled: n ? null : true, title: n ? 'Show open ' + SEV_LABEL[k].toLowerCase() + ' findings' : null, onclick: function () { clearFilters(); go('findings', { sev: [k], status: r.accepted_count ? 'open' : '', limit: 20 }); } },
          h('span', { 'class': 'v', text: String(n) }), h('span', { 'class': 'l', text: SEV_LABEL[k] }))));
    });
    var provisional = cov.verified < selectedOf(cov);
    figs.appendChild(h('li', { 'class': 'ax-fig risk sev-' + (SEV_LABEL[risk.grade] ? risk.grade : 'unknown') }, h('div', null,
      h('span', { 'class': 'v' }, hasScore ? String(score) : '—', hasScore ? h('span', { 'class': 'u', text: '/100' }) : null),
      h('span', { 'class': 'l' }, 'Risk ' + (hasScore ? '' : 'unavailable '), h('strong', { text: SEV_LABEL[risk.grade] || SEV_LABEL.unknown }), (hasScore ? ', higher is worse' : '') + (provisional ? ' (provisional)' : '')))));
    var ms = r.baselines && r.baselines.secure;
    if (ms && typeof ms.pct === 'number') figs.appendChild(h('li', { 'class': 'ax-fig risk' }, h('button', { type: 'button', title: 'Microsoft\u2019s own score. Compare it with the evidence', onclick: function () { go('baselines'); } },
      h('span', { 'class': 'v' }, String(ms.pct), h('span', { 'class': 'u', text: '%' })), h('span', { 'class': 'l', text: 'Secure Score, higher is better' }))));

    // The scope of the run is on the status line of every page; here it is kept with the evidence behind the figures.
    var verdict = r.verdict || '', scopeAt = verdict.indexOf(' ' + selectedOf(cov) + ' of ' + cov.all + ' collectors were selected and ');
    var lead = scopeAt > 0 ? verdict.slice(0, scopeAt) : verdict, scope = scopeAt > 0 ? verdict.slice(scopeAt + 1) : '';
    var said = h('section', { 'class': 'ax-lead', 'aria-label': 'Conclusion' },
      h('div', null, h('p', { 'class': 'verdict', text: lead }), r.action ? h('p', { 'class': 'ax-muted', text: r.action }) : null),
      m.routes.length ? h('button', { type: 'button', 'class': 'btn btn-secondary', 'data-noprint': '', onclick: function () { go('paths'); } }, 'View attack paths') : null);
    var acceptedBySeverity = SEVS.filter(function (k) { return acceptedCounts[k]; }).map(function (k) {
      return acceptedCounts[k] + ' ' + SEV_LABEL[k].toLowerCase();
    });
    var acceptedLine = !lost && r.accepted_count ? h('p', { 'class': 'ax-muted', style: 'font-size:var(--fs-caption)',
      text: 'Accepted risks outside the open counts: ' + r.accepted_count + (acceptedBySeverity.length ? ' (' + acceptedBySeverity.join(', ') + ')' : '') + '.' }) : null;

    // What the figures rest on: one row each, folded on screen.
    var scale = h('div', { 'class': 'ax-scale', role: 'img', 'aria-label': 'Score ' + score + ' of 100 on the scale ' + bands.map(function (b) { return b.grade + ' ' + b.from + '–' + b.to; }).join(', ') });
    var bandRow = h('div', { 'class': 'ax-scale-bands' });
    var labRow = h('div', { 'class': 'ax-scale-labels', 'aria-hidden': 'true' });
    bands.forEach(function (b) {
      var w = (b.to - b.from) + '%';
      bandRow.appendChild(h('span', { style: 'width:' + w }));
      labRow.appendChild(h('span', { style: 'width:' + w, text: b.to - b.from >= 8 ? SEV_LABEL[b.grade] || b.grade : '' }));
    });
    if (hasScore) bandRow.appendChild(h('span', { 'class': 'mark', style: 'left:' + Math.min(99.5, score) + '%' }));
    add(scale, [bandRow, labRow]);
    var cs = contractState(r);
    var row = function (label, value, note) { return h('div', { 'class': 'ax-basis-row' }, h('dt', { text: label }), h('dd', null, value), h('dd', { 'class': 'ax-muted' }, note)); };
    var basis = fold('Evidence behind the figures', '', h('dl', { 'class': 'ax-basis' },
      row('Risk score', hasScore ? scale : 'Unavailable', 'Open findings and coverage gaps can affect the score.'),
      row('Proof', lost ? '—' : meter(m.supported, total, 'cite a full record', proofBreakdown(m)), 'Findings whose evidence references resolve.'),
      row('Collectors', meter(cov.verified, selectedOf(cov), 'verified', 'selected but not verified'), scope || scopeText(cov) + '.'),
      row('Detection', det ? h('strong', { text: det.counts.on + '/' + detKnown(det) }) : 'Not collected', det ? detText(det) + '. This is configuration, not proof that an attack would be seen.' : ''),
      row('Bundle contract', cs === 'valid' ? pill('pass', 'Schema checks pass') : cs === 'invalid' ? pill('fail', 'Schema checks fail') : pill('not_verified', 'No validation result recorded'), 'validation.json (schema checks) · ' + integrityNote(r))));

    var open = m.findings.filter(function (f) { return f.status === 'open'; });
    var fix = open.slice().sort(function (a, b) { return SEVS.indexOf(a.severity) - SEVS.indexOf(b.severity) || proofRank(a) - proofRank(b) || ordinalOf(a) - ordinalOf(b); }).slice(0, 5);
    var caveat = scopeText(cov) + '.';
    var fixSec = h('section', { 'aria-labelledby': 'h-fixfirst', 'class': 'ax-col', style: 'min-width:0' },
      h('h2', { id: 'h-fixfirst', 'class': 'ax-h2 ax-sec-h', title: 'Open findings by severity, then by strength of evidence', text: 'Priority findings' }));
    if (fix.length) {
      var ol = h('ol');
      fix.forEach(function (f) {
        ol.appendChild(h('li', { 'class': 'ax-rule' },
          h('button', { type: 'button', 'class': 'ax-fix-row', onclick: function () { openFinding(f); } },
            sevBadge(f.severity), h('span', { 'class': 't', text: f.title }), h('span', { 'class': 'o ax-muted', title: f.object || null, text: f.object }))));
      });
      fixSec.appendChild(ol);
    } else {
      fixSec.appendChild(h('p', { 'class': 'ax-none', text: lost ? findingsLostText(r) : 'No open findings in the areas checked. ' + caveat }));
    }
    var maxArea = Math.max.apply(null, [1].concat(m.areas.map(function (a) { return a.open; })));
    var areaSec = h('section', { 'aria-labelledby': 'h-areas', 'class': 'ax-col', style: 'min-width:0' },
      h('h2', { id: 'h-areas', 'class': 'ax-h2 ax-sec-h', text: 'Open by area' }));
    m.areas.forEach(function (a) {
      if (!a.open) return;
      areaSec.appendChild(h('div', { 'class': 'ax-area-row' }, h('span', { text: a.label }), h('span', { 'class': 'bar', 'aria-hidden': 'true', style: 'width:' + (100 * a.open / maxArea).toFixed(1) + '%' }), h('span', { 'class': 'n', text: String(a.open) })));
    });
    (r.nv_areas || []).forEach(function (a) {
      areaSec.appendChild(h('div', { 'class': 'ax-area-row nv' }, h('span', { text: a.label }), h('span', { 'class': 'ax-row ax-muted', style: 'gap:8px;font-size:var(--fs-caption)' }, pill('not_verified'), a.reason)));
    });
    if (lost) areaSec.appendChild(h('p', { 'class': 'ax-muted', style: 'font-size:var(--fs-body)', text: 'Findings not available, so no area can be called clear.' }));
    else if (!r.open_count) areaSec.appendChild(h('p', { 'class': 'ax-muted', style: 'font-size:var(--fs-body)', text: 'No open findings in any checked area.' }));

    var meta = r.meta || {};
    var rows = [['Tenant', meta.display_name], ['Tenant ID', meta.tenant_id, 1], ['Run ID', r.run_id || 'Not recorded', 1], ['Folder', r.run_name, 1]]
      .concat((r.dates || []).map(function (d) { return [d.label, d.value]; }))
      .concat([['Mode', r.mode_label], ['Platform', r.platform_label], ['Preset', r.preset || (r.plane ? 'none · ' + r.plane + ' plane' : ''), 1], ['Tool', RAW.generator]]);
    var dl = h('dl', { 'class': 'ax-meta-grid' });
    rows.forEach(function (row) { dl.appendChild(h('div', null, h('dt', { text: row[0] }), h('dd', { 'class': row[2] ? 'ax-mono' : null, text: row[1] || '—' }))); });

    add(sec, [
      h('h1', { id: 'h-overview', 'class': 'ax-sr', text: 'Risk overview' }),
      h('div', { 'class': 'ax-col', style: 'gap:var(--s2)' }, figs, acceptedLine), said,
      h('div', { 'class': 'ax-split' }, fixSec, areaSec),
      h('div', { 'class': 'ax-folds' }, basis, fold('Run details', '', dl))
    ]);
    sec.className = 'ax-view gap-26';
  }

  function openFinding(f) {
    // Keep the reader's search and filters: they are cleared only when they would hide the chosen row, and the
    // previous state is kept so the way back restores it.
    var prev = { view: S.view, q: S.q, sev: S.sev.slice(), area: S.area, fw: S.fw, status: S.status, limit: S.limit };
    if (filtered().indexOf(f) < 0) clearFilters();
    var idx = filtered().indexOf(f);
    go('findings', { open: f.id, sort: 'severity', dir: 1, limit: Math.max(S.limit, Math.ceil((idx + 1) / 20) * 20), focusFid: f.id, back: prev });
  }

  // ------------------------------------------------------------------ findings
  // Search, area, framework and status; the severity chips are applied on top of this.
  function matchesBase(f, q) {
    return (!S.area || f.area === S.area) && (!S.fw || tagsOf(f).some(function (t) { return t.fw === S.fw; })) &&
      (!S.status || f.status === S.status) && (!q || hayOf(f).indexOf(q) >= 0);
  }
  function filtered() {
    // A print is the whole selected run: no search, severity, area, framework or status filter narrows it.
    if (S.printing) return M().findings;
    var q = S.q.trim().toLowerCase();
    return M().findings.filter(function (f) { return (!S.sev.length || S.sev.indexOf(f.severity) >= 0) && matchesBase(f, q); });
  }
  // findingsHook(f) opens or closes a finding; findingsLayout() moves the open one when the screen becomes narrow or wide.
  var CARDS = {}, findingsHook = null, findingsLayout = null, pendingFind = null, SEARCH_PAUSE_MS = 120;
  // What an opened finding says: beside the list on a wide screen, under its row on a narrow one and on paper.
  function findingBody(f, headingTag) {
    var para = function (title, text, strong) { return text ? h('section', null, h(headingTag, { 'class': 'ax-h4', text: title }), h('p', { 'class': strong ? 'ax-strong' : null, text: text })) : null; };
    var objs = f.affected_objects || [];
    var objList = h('ul', { 'class': 'ax-objs' });
    objs.slice(0, 60).forEach(function (o) { objList.appendChild(h('li', { text: o })); });
    if (objs.length > 60) objList.appendChild(h('li', { text: '+ ' + (objs.length - 60) + ' more in findings.json' }));
    var acceptedNote = f.status === 'accepted' ? (f.acceptance ? f.acceptance.text : 'Recorded acceptance; the run holds no further detail.') + ' Still listed so the decision stays visible.' : null;
    var refs = f.evidence_refs || [];
    var tags = h('ul', { 'class': 'ax-objs' });
    tagsOf(f).forEach(function (t) { tags.appendChild(h('li', null, fwTag(t.label, t.id))); });
    return [
      h('div', { 'class': 'ax-col ax-said' },
        acceptedNote ? para('Accepted risk', acceptedNote) : null,
        para('What was found', f.description), para('How to fix it', f.remediation, true), para('Impact', f.impact),
        h('section', null, h(headingTag, { 'class': 'ax-h4', text: objs.length === 1 ? 'Affected object' : 'Affected objects (' + objs.length + ')' }), objs.length ? objList : h('p', { 'class': 'ax-muted', text: 'No object recorded; the finding applies to the tenant setting.' }))),
      h('div', { 'class': 'ax-col ax-said' },
        refs.length ? refs.slice(0, 3).map(function (ref) { return evidenceBlock(ref.artifact_path, ref.record_key, ref.collector || f.collector); }) : h('div', { 'class': 'ax-notice' }, pill('missing'), h('span', { text: 'No evidence record is linked to this finding.' })),
        refs.length > 3 ? h('p', { 'class': 'ax-muted', text: (refs.length - 3) + ' more evidence references in findings.json.' }) : null,
        tagsOf(f).length ? fold(plural(tagsOf(f).length, 'framework control'), '', tags) : null,
        h('p', { 'class': 'ax-muted' }, 'Rule ', h('span', { 'class': 'ax-mono ax-break', text: f.rule_id || '—' })))];
  }
  function findingCard(f) {
    // Evidence rule for a print: critical and high findings are expanded, the rest are listed collapsed, whatever was open on screen.
    var open = S.printing ? (f.severity === 'critical' || f.severity === 'high') : S.open === f.id;
    var under = open && (S.printing || S.inlineDetails);
    var safe = f.n.replace(/[^A-Za-z0-9]/g, '-');
    var titleId = 'ft-' + safe, panelId = 'fp-' + safe;
    // The ID does not change between runs: it is with the opened finding, on paper and in the tooltip, not on every row.
    var idLine = f.id && (S.printing || under) ? h('span', { 'class': 'ax-mono ax-muted ax-break', style: 'font-size:var(--fs-caption)', text: f.id }) : null;
    var btn = h('button', { type: 'button', 'class': 'ax-card-btn', 'aria-expanded': open ? 'true' : 'false', 'aria-controls': under ? panelId : open ? 'ax-detail' : null },
      h('span', { 'class': 'c-sev' }, sevBadge(f.severity)),
      h('span', { 'class': 'c-title' }, h('span', { id: titleId, 'class': 'ax-card-title', text: f.title }), f.status === 'accepted' ? pill('accepted') : null, idLine),
      h('span', { 'class': 'c-obj', title: f.object || null, text: f.object || '' }),
      h('span', { 'class': 'c-area', text: f.area_label }),
      h('span', { 'class': 'c-ref', title: (f.id ? 'Finding ID ' + f.id + '. ' : '') + 'The short number belongs to this page only.', text: f.n }),
      h('span', { 'class': 'c-proof' }, proofMark(f)));
    btn.addEventListener('click', function () { if (findingsHook) findingsHook(f); });
    var card = h('article', { 'class': 'ax-card' + (open ? ' open' : ''), 'aria-labelledby': titleId, 'data-fid': f.id }, h('h3', null, btn));
    if (under) card.appendChild(h('div', { id: panelId, role: 'region', 'aria-labelledby': titleId, 'class': 'ax-card-panel' }, findingBody(f, 'h4')));
    CARDS[f.id] = card;
    return card;
  }
  function viewFindings(sec) {
    var r = R(), m = M(), total = m.findings.length, cov = r.coverage || { verified: 0, all: 0 };
    sec.className = 'ax-view gap-18' + (m.supported < total ? ' ax-proof-wide' : '');   // every row keeps the same columns
    if (S.back) {
      var back = S.back;
      sec.appendChild(h('p', { 'class': 'ax-row', style: 'gap:10px;font-size:var(--fs-body)' },
        h('button', { type: 'button', 'class': 'btn btn-secondary', onclick: function () {
          go(back.view, { q: back.q, sev: back.sev, area: back.area, fw: back.fw, status: back.status, limit: back.limit });
        } }, 'Back to ' + (VIEW_TITLE[back.view] || back.view)),
        h('span', { 'class': 'ax-muted', text: 'Your earlier search and filters are kept.' })));
    }
    var head = vhead('h-findings', findingsUnavailable(r) ? 'Findings not available' : plural(total, 'finding'), 'Each finding shows the evidence it cites; its proof label says whether those references resolved. Select a finding to read it, and use the arrow keys to move through the list.');
    sec.appendChild(head);
    var nv = r.nv_areas || [];
    if (nv.length) {
      sec.appendChild(h('div', { 'class': 'ax-notice' }, pill('not_verified'),
        h('span', { text: nv.map(function (a) { return a.label + ' (' + a.reason.charAt(0).toLowerCase() + a.reason.slice(1) + ')'; }).join(' and ') + (nv.length === 1 ? ' was' : ' were') + ' not checked. No findings there is not a pass.' })));
    }
    if (findingsUnavailable(r)) {
      sec.appendChild(emptyFrame('not_verified', 'Not available', 'Findings not available', findingsLostText(r)));
      return;
    }
    if (!total) {
      sec.appendChild(bp('div', 'dashed ax-empty', { style: 'max-width:720px' }, h('strong', { text: 'No findings in what was checked' }),
        h('p', { text: scopeText(cov) + '. An empty list is not a clean bill of health for areas that were never collected.' }),
        h('span', null, h('button', { type: 'button', 'class': 'btn btn-secondary', onclick: function () { go('access'); } }, 'See what was collected'))));
      return;
    }
    var counts = r.counts || {};
    var search = h('input', { 'class': 'input', type: 'search', placeholder: 'Search title, object, rule or control ID', 'aria-label': 'Search findings' });
    search.value = S.q;
    // Typing is coalesced: the state is kept current on every key, the list is rebuilt once the typing pauses.
    search.addEventListener('input', function () {
      S.q = search.value; S.limit = 20;
      if (pendingFind) clearTimeout(pendingFind);
      pendingFind = setTimeout(function () { pendingFind = null; refresh(); }, SEARCH_PAUSE_MS);
    });
    var mkSelect = function (label, value, options, onchange) {
      var sel = h('select', { 'class': 'input' });
      options.forEach(function (o) { sel.appendChild(h('option', { value: o.value, text: o.label })); });
      sel.value = value;
      sel.addEventListener('change', function () { onchange(sel.value); S.limit = 20; refresh(); });
      return { el: h('label', { 'class': 'ax-pick' }, h('span', { text: label }), sel), sel: sel };
    };
    var areaSel = mkSelect('Area', S.area, [{ value: '', label: 'All' }].concat(m.areas.map(function (a) { return { value: a.key, label: a.label }; })), function (v) { S.area = v; });
    var fwSel = mkSelect('Framework', S.fw, [{ value: '', label: 'All' }].concat(m.fwOptions), function (v) { S.fw = v; });
    var stSel = mkSelect('Status', S.status, [{ value: '', label: 'Any' }, { value: 'open', label: 'Open' }, { value: 'accepted', label: 'Accepted risk' }], function (v) { S.status = v; });
    var chips = h('div', { role: 'group', 'aria-label': 'Filter by severity', 'class': 'ax-row', style: 'gap:6px' });
    var chipEls = {}, chipCnt = {};
    SEVS.forEach(function (sv) {
      if ((sv === 'unknown' || sv === 'info') && !counts[sv]) return;
      var bars = h('span', { 'class': 'bars', 'aria-hidden': 'true' });
      for (var i = 0; i < 4; i++) bars.appendChild(h('i', { 'class': i < SEV_LEVEL[sv] ? 'on' : null, style: 'height:' + (3 + i * 2) + 'px' }));
      chipCnt[sv] = h('span', { 'class': 'cnt', text: String(counts[sv] || 0) });
      var c = h('button', { type: 'button', 'class': 'ax-chip sevchip sev-' + sv, 'aria-pressed': 'false', disabled: counts[sv] ? null : true }, bars, SEV_LABEL[sv], chipCnt[sv]);
      c.addEventListener('click', function () {
        var at = S.sev.indexOf(sv);
        if (at >= 0) S.sev.splice(at, 1); else S.sev.push(sv);
        S.limit = 20; refresh();
      });
      chipEls[sv] = c; chips.appendChild(c);
    });
    var live = h('span', { 'role': 'status', 'aria-atomic': 'true', style: 'white-space:nowrap' });
    var scopeNote = h('span', { 'class': 'ax-muted', style: 'font-size:var(--fs-caption)' });
    var clearBtn = h('button', { type: 'button', 'class': 'btn btn-ghost', style: 'font-size:var(--fs-body)', onclick: function () {
      clearFilters();
      search.value = '';
      areaSel.sel.value = '';
      fwSel.sel.value = '';
      stSel.sel.value = '';
      refresh();
      search.focus();
    } }, 'Clear filters');
    head.appendChild(h('div', { 'class': 'ax-count', 'data-noprint': '' }, live, scopeNote));
    sec.appendChild(h('div', { 'class': 'ax-filters', 'data-noprint': '' },
      h('label', { 'class': 'ax-search' }, h('span', { 'class': 'ax-sr', text: 'Search' }), icon('search', 16), search),
      chips, areaSel.el, fwSel.el, stSel.el, clearBtn));
    // Column headings sort the list; the first press on Proof brings the weakest proof to the top.
    var sorts = {};
    var headRow = h('div', { 'class': 'ax-fhead', role: 'group', 'aria-label': 'Sort the findings', 'data-noprint': '' }, [['severity', 'Severity'], ['title', 'Finding'], ['object', 'Object'], ['area_label', 'Area'], [null, 'Ref'], ['proof', 'Proof']].map(function (c) {
      if (!c[0]) return h('span', { 'class': 'c-ref', text: c[1] });
      var said = h('span', { 'class': 'ax-sr' });
      sorts[c[0]] = { said: said, btn: h('button', { type: 'button', 'class': 'ax-sort' + (c[0] === 'object' ? ' c-obj' : c[0] === 'area_label' ? ' c-area' : ''), onclick: function () {
        S.dir = S.sort === c[0] ? -S.dir : 1; S.sort = c[0]; S.limit = 20; refresh();
      } }, h('span', { text: c[1] }), said, icon('chevron-down', 14, { cls: 'ax-dir' })) };
      return sorts[c[0]].btn;
    }));
    var list = h('div', { 'class': 'ax-col' });
    var tail = h('div', { 'class': 'ax-col', style: 'padding-top:var(--s4)' });
    // The details stay beside the list, so that the next finding is one press away.
    var iconBtn = function (label, name, cls, run) { return h('button', { type: 'button', 'class': 'ax-tool' + (cls || ''), 'aria-label': label, title: label, onclick: run }, icon(name, 18)); };
    var prevBtn = iconBtn('Previous finding', 'chevron-down', ' up', function () { step(-1); }), nextBtn = iconBtn('Next finding', 'chevron-down', '', function () { step(1); });
    var paneSev = h('div', { 'class': 'ax-row', style: 'gap:var(--s3);flex:1;min-width:0' }), paneBody = h('div', { 'class': 'ax-pane-body' });
    var pane = h('section', { id: 'ax-detail', 'class': 'ax-detail', 'aria-label': 'Finding details', 'data-noprint': '' },
      h('div', { 'class': 'ax-pane-head' }, paneSev, prevBtn, nextBtn, iconBtn('Close details', 'x', '', function () { close(); })), paneBody);
    var frame = h('div', { 'class': 'ax-md' }, h('div', { 'class': 'ax-col', style: 'min-width:0' }, headRow, list, tail), pane);
    pane.hidden = true;
    sec.appendChild(frame);

    // What is on the page: the filter signature it was built for, the severity groups and the findings in them.
    var drawn = { sig: null, groups: {}, items: [], matches: null };
    function byId(id) { return drawn.items.filter(function (f) { return f.id === id; })[0] || null; }
    function swapCard(f) {
      var old = f && CARDS[f.id];
      if (old && old.parentNode) old.parentNode.replaceChild(findingCard(f), old);
    }
    function drawPane() {
      var f = S.printing || S.inlineDetails ? null : byId(S.open);
      frame.classList.toggle('open', !!f);
      pane.hidden = !f;
      clear(paneSev); clear(paneBody);
      if (!f) return;
      add(paneSev, [sevBadge(f.severity), h('span', { 'class': 'ax-muted', text: f.area_label }), f.status === 'accepted' ? pill('accepted') : null, f.proof === 'supported' ? null : pill(f.proof || 'missing')]);
      add(paneBody, [h('h2', { 'class': 'ax-pane-title', text: f.title }), f.id ? h('p', { 'class': 'ax-mono ax-muted ax-break', style: 'font-size:var(--fs-caption);user-select:all', text: f.id }) : null, findingBody(f, 'h3')]);
      paneBody.scrollTop = 0; pane.scrollTop = 0;
      var at = drawn.items.indexOf(f);
      prevBtn.disabled = at === 0;
      nextBtn.disabled = at === drawn.items.length - 1;
    }
    function show(id) {
      var was = byId(S.open);
      S.open = id;
      if (was) swapCard(was);
      swapCard(byId(id));
      drawPane();
    }
    function rowButton(id) { return CARDS[id] ? CARDS[id].querySelector('.ax-card-btn') : null; }
    function focusRow(id) { var b = rowButton(id); if (b) b.focus(); }
    function close() { var was = S.open; show(null); focusRow(was); }
    function step(by) {
      var next = drawn.items[drawn.items.indexOf(byId(S.open)) + by];
      if (!next) return;
      show(next.id);
      try { CARDS[next.id].scrollIntoView({ block: 'nearest' }); } catch (e) { /* ignore */ }
    }
    findingsHook = function (f) { if (S.open === f.id) close(); else { show(f.id); focusRow(f.id); } };
    findingsLayout = function () {
      var card = CARDS[S.open], focus = document.activeElement;
      var restore = focus && card && (card.contains(focus) || pane.contains(focus));
      swapCard(byId(S.open));
      drawPane();
      if (restore) focusRow(S.open);
    };
    list.addEventListener('keydown', function (e) {
      if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
      var at = drawn.items.map(function (f) { return rowButton(f.id); }).indexOf(e.target);
      var next = at < 0 ? null : drawn.items[at + (e.key === 'ArrowDown' ? 1 : -1)];
      if (!next) return;
      e.preventDefault();
      if (S.open && !S.inlineDetails) show(next.id);
      focusRow(next.id);
    });
    frame.addEventListener('keydown', function (e) { if (e.key === 'Escape' && S.open) close(); });
    // The run lists its findings by severity. Any other order is one plain list; a finding without a value comes last.
    function ordered(rows) {
      if (S.printing || (S.sort === 'severity' && S.dir > 0)) return rows;
      var val = function (f) { return S.sort === 'severity' ? SEVS.indexOf(f.severity) : S.sort === 'proof' ? -proofRank(f) : String(f[S.sort] || '').toLowerCase(); };
      return rows.slice().sort(function (a, b) {
        var x = val(a), y = val(b);
        if (x === y) return ordinalOf(a) - ordinalOf(b);
        if (x === '' || y === '') return x === '' ? 1 : -1;
        return (x < y ? -1 : 1) * S.dir;
      });
    }
    function groupFor(sv, n) {
      var plain = !S.printing && !(S.sort === 'severity' && S.dir > 0);
      if (plain) sv = 'all';
      var g = drawn.groups[sv];
      if (g) return g;
      if (plain) { g = drawn.groups.all = { el: h('div', { 'class': 'ax-col' }), cnt: null }; list.appendChild(g.el); return g; }
      var cnt = h('span', { 'class': 'cnt', text: String(n), title: 'Findings of this severity that match the current search and filters' });
      var el = h('section', { 'aria-label': SEV_LABEL[sv] + ' findings', 'class': 'ax-col ax-group' },
        h('h2', { 'class': 'ax-group-h' }, SEV_LABEL[sv], cnt));
      var before = null;
      for (var i = SEVS.indexOf(sv) + 1; i < SEVS.length && !before; i++) if (drawn.groups[SEVS[i]]) before = drawn.groups[SEVS[i]].el;
      if (before) list.insertBefore(el, before); else list.appendChild(el);
      g = drawn.groups[sv] = { el: el, cnt: cnt };
      return g;
    }
    function matchingFindings(all, q) {
      // One pass over the run: what matches, how many per severity, and what each severity chip would add.
      var rows = [], rowSev = {}, facet = {};
      m.findings.forEach(function (f) {
        if (!all && !matchesBase(f, q)) return;
        facet[f.severity] = (facet[f.severity] || 0) + 1;
        if (!all && S.sev.length && S.sev.indexOf(f.severity) < 0) return;
        rows.push(f);
        rowSev[f.severity] = (rowSev[f.severity] || 0) + 1;
      });
      return { rows: ordered(rows), rowSev: rowSev, facet: facet };
    }
    function refresh(focusFinding) {
      if (pendingFind) { clearTimeout(pendingFind); pendingFind = null; }
      SEVS.forEach(function (sv) { if (chipEls[sv]) chipEls[sv].setAttribute('aria-pressed', S.sev.indexOf(sv) >= 0 ? 'true' : 'false'); });
      // A print is the whole selected run. Showing more keeps the same filtered and sorted findings.
      var all = S.printing, q = all ? '' : S.q.trim().toLowerCase();
      var sig = JSON.stringify([q, S.sev.slice().sort(), S.area, S.fw, S.status, all, S.sort, S.dir]);
      var matches = drawn.sig === sig ? drawn.matches : matchingFindings(all, q);
      var rows = matches.rows, rowSev = matches.rowSev, facet = matches.facet;
      var scoped = !all && !!(q || S.area || S.fw || S.status);
      SEVS.forEach(function (sv) {
        if (!chipEls[sv]) return;
        var n = scoped ? (facet[sv] || 0) : (counts[sv] || 0);
        chipCnt[sv].textContent = String(n);
        chipEls[sv].disabled = n === 0 && S.sev.indexOf(sv) < 0;
      });
      Object.keys(sorts).forEach(function (k) {
        var on = S.sort === k;
        sorts[k].btn.classList.toggle('on', on); sorts[k].btn.classList.toggle('up', on && S.dir > 0);
        sorts[k].said.textContent = on ? (S.dir > 0 ? ', sorted, press to reverse' : ', sorted in reverse') : '';
      });
      [[areaSel, S.area], [fwSel, S.fw], [stSel, S.status]].forEach(function (p) { p[0].el.classList.toggle('on', !!p[1]); });
      scopeNote.classList.toggle('ax-sr', !scoped);   // worth a line only when the counts are not the whole run's
      scopeNote.textContent = scoped ? 'Severity counts follow the search and filters above.' : 'Severity counts are for the whole run.';
      var limited = S.printing ? rows : rows.slice(0, S.limit);
      live.textContent = 'Showing ' + limited.length + ' of ' + total + ' findings'
        + (rows.length !== total ? ' (' + rows.length + ' match)' : '');
      clearBtn.hidden = all || !(q || S.sev.length || S.area || S.fw || S.status);

      var fresh = limited;
      if (drawn.sig === sig && drawn.items.length <= limited.length && drawn.items.every(function (f, i) { return limited[i] === f; })) {
        fresh = limited.slice(drawn.items.length);   // same filters, a longer limit: only the new cards are built
      } else {
        clear(list); drawn.groups = {}; CARDS = {};
      }
      drawn.sig = sig; drawn.items = limited; drawn.matches = matches;
      var focusButton = null;
      fresh.forEach(function (f) {
        var g = groupFor(f.severity, rowSev[f.severity] || 0);
        var card = findingCard(f);
        g.el.appendChild(card);
        if (f === focusFinding) focusButton = card.querySelector('.ax-card-btn');
      });
      SEVS.forEach(function (sv) { if (drawn.groups[sv]) drawn.groups[sv].cnt.textContent = String(rowSev[sv] || 0); });

      clear(tail);
      if (!rows.length) {
        tail.appendChild(bp('div', 'dashed', { style: 'padding:24px;display:flex;flex-direction:column;align-items:flex-start;gap:8px' },
          h('strong', { style: 'font-family:var(--font-heading);font-size:var(--fs-metric);font-weight:600', text: 'No findings match these filters' }),
          h('button', { type: 'button', 'class': 'btn btn-secondary', onclick: function () { clearBtn.click(); } }, 'Clear filters')));
      }
      if (!S.printing && rows.length > limited.length) {
        var rest = rows.length - limited.length;
        tail.appendChild(h('button', { type: 'button', 'class': 'btn btn-secondary', 'data-noprint': '', style: 'align-self:flex-start', onclick: function () {
          S.limit += 20;
          refresh(rows[limited.length]);
        } },
          'Show ' + Math.min(20, rest) + ' more · ' + rest + ' remaining'));
      }
      // A filter that hides the open finding closes it: the details never show what the list does not.
      if (S.open && !byId(S.open)) S.open = null;
      drawPane();
      if (focusButton) focusButton.focus();
    }
    refresh();
  }

  // ------------------------------------------------------------------ attack paths
  // Every account or app that starts this route: the list of names holds only the first of them.
  function footholdsOf(p) { return p.foothold_count || 1 + (p.also || []).length; }
  function pathFlow(p) {
    var hops = p.hops || [];
    var cut = p.break_index;
    var sel = !S.printing && S.hop[p.id] !== undefined ? S.hop[p.id] : (cut !== null && cut !== undefined ? cut : 0);
    var wrap = h('div', { 'class': 'ax-flow-wrap' });
    // Nodes (170 each) and edges (150 each) in a row, plus the 6px of padding either side of .ax-flow.
    var need = (hops.length + 1) * 170 + hops.length * 150 + 12;
    var flow = h('ol', { 'class': 'ax-flow', 'data-need': String(need), 'aria-label': 'Attack path from ' + p.source + ' to ' + p.target + ', ' + plural(hops.length, 'hop') });
    var node = function (label, type, i, last) {
      var first = i === 0;
      var typeLabel = NODE_LABEL[type] || type;
      var kicker = first ? 'Foothold · ' + (type === 'entry' ? p.foothold_label : typeLabel) : last ? 'Tier-0 control · ' + typeLabel : typeLabel;
      return bp('li', 'ax-node' + (last ? ' tier0' : ''), null,
        h('span', { 'class': 'k', text: kicker }),
        h('span', { 'class': 'lbl' }, icon(NODE_ICON[type] || 'user', 20), h('span', { text: label })));
    };
    var chips = [];
    hops.forEach(function (hp, i) {
      if (i === 0) flow.appendChild(node(hp.from, hp.from_type, 0, false));
      var isCut = i === cut;
      var line = h('span', { 'class': 'ax-line', 'aria-hidden': 'true' }, h('span', { 'class': 'seg' }));
      if (isCut) add(line, [h('span', { 'class': 'ax-scissors' }, icon('scissors', 14)), h('span', { 'class': 'seg' })]);
      line.appendChild(icon('arrowhead', 10, { cls: 'arrow' }));
      var chip = h('button', { type: 'button', 'class': 'ax-tech', 'aria-pressed': sel === i ? 'true' : 'false', 'aria-label': 'Show evidence for hop ' + (i + 1) + ': ' + hp.from + ' ' + hp.rel + ' ' + hp.to + ', ATT&CK ' + hp.technique }, hp.technique || 'evidence', icon('file', 11));
      chip.addEventListener('click', function () {
        // Only the evidence for the chosen hop changes: the diagram, break point and other hops stay as drawn.
        S.hop[p.id] = i;
        chips.forEach(function (c, k) { c.setAttribute('aria-pressed', k === i ? 'true' : 'false'); });
        showHop(i);
      });
      chips.push(chip);
      flow.appendChild(h('li', { 'class': 'ax-edge' + (isCut ? ' cut' : '') },
        h('span', { 'class': 'rel', text: hp.rel + (hp.eligible ? ' (PIM)' : '') }), line, chip,
        isCut ? h('span', { 'class': 'ax-breakhere', text: 'Break here' }) : null));
      flow.appendChild(node(hp.to, hp.to_type, i + 1, i === hops.length - 1));
    });
    var also = p.also || [], unnamed = footholdsOf(p) - 1 - also.length;
    var others = also.join(', ') + (unnamed > 0 ? ' and ' + unnamed + ' more' : '');
    var cutHop = cut !== null && cut !== undefined ? hops[cut] : null;
    // Grouped accounts share every hop but their own first link (an entry step, when recorded, comes before it), so only a
    // cut after that link closes their routes too.
    var firstLink = hops.length && ['no_mfa', 'credential', 'third_party'].indexOf(hops[0].edge) >= 0 ? 1 : 0;
    var breakBox = bp('section', 'ax-breakit' + (p.fix ? '' : ' none'), null,
      h('span', { 'class': 'k' }, icon('scissors', 14), p.fix ? 'Recorded break point · hop ' + (cut + 1) + ' (' + cutHop.from + ' ' + cutHop.rel + ' ' + cutHop.to + ')' : 'No single break point recorded'),
      h('span', { 'class': 'fix', text: p.fix || 'This route has no recorded single change that closes it' }),
      h('span', { 'class': 'ax-muted', style: 'font-size:var(--fs-body);text-wrap:pretty', text: p.fix_detail }),
      p.fix && also.length ? h('span', { 'class': 'ax-muted', style: 'font-size:var(--fs-caption)', text: cut > firstLink ? 'The same cut also applies to routes from ' + others + '.' : 'This cut does not close the routes from ' + others + '. Each of these reaches the same target through its own first link, and every one of those links must be cut too.' }) : null);
    var evCol = h('div', { 'class': 'ax-col', style: 'gap:8px;min-width:0' });
    function showHop(at) {
      var sh = hops[at] || hops[0];
      clear(evCol);
      if (!sh) return;
      sel = at;
      add(evCol, [h('span', { 'class': 'ax-muted', style: 'font-size:var(--fs-caption)' }, 'Hop ' + (sel + 1) + ' of ' + hops.length + ' · ', h('strong', { style: 'color:var(--color-text);font-weight:600', text: sh.technique_name }), ' (' + (sh.technique || '—') + ')'),
        sh.evidence && sh.evidence.key ? evidenceBlock(sh.evidence.artifact, sh.evidence.key, sh.evidence.collector, 'Evidence for hop ' + (sel + 1) + ' · ' + sh.rel) : h('p', { 'class': 'ax-muted', style: 'font-size:var(--fs-body)', text: 'No evidence reference recorded for this hop.' })]);
    }
    showHop(sel);
    add(wrap, [flow, h('div', { 'class': 'ax-grid', style: 'grid-template-columns:repeat(auto-fit, minmax(min(100%, 300px), 1fr));gap:18px' }, breakBox, evCol)]);
    return wrap;
  }
  // One layout pass for a scope: every width is read first, then every class is written, so the browser lays out once.
  // A route diagram goes vertical when its container is narrower than its own need (nodes, edges and padding);
  // a table shows its heading row only when its rows fit in one line, otherwise each cell carries its own label.
  function layoutPass(scope, extra) {
    var base = scope || document;
    var flows = base.querySelectorAll('.ax-flow'), tables = base.querySelectorAll('[data-wide-need]');
    var fw = [], tw = [], i;
    var pre = extra ? extra.read() : null;
    for (i = 0; i < flows.length; i++) fw.push(flows[i].parentNode ? flows[i].parentNode.getBoundingClientRect().width : 0);
    for (i = 0; i < tables.length; i++) tw.push(tables[i].getBoundingClientRect().width);
    if (extra) extra.write(pre);
    for (i = 0; i < flows.length; i++) flows[i].classList.toggle('vertical', S.narrow || S.printing || (fw[i] > 0 && fw[i] < Number(flows[i].getAttribute('data-need'))));
    for (i = 0; i < tables.length; i++) tables[i].classList.toggle('wide', !S.printing && tw[i] > 0 && tw[i] >= Number(tables[i].getAttribute('data-wide-need')));
  }
  // An illustrative sequence is a list of related findings, not a route: no account, destination, hop, technique or fix.
  function sequenceItem(p) {
    var ol = h('ol', { 'class': 'ax-col', style: 'gap:6px;padding:12px 16px' });
    (p.stages || []).forEach(function (st) {
      var f = M().findings.filter(function (x) { return x.id === st.finding_id; })[0];
      ol.appendChild(h('li', { 'class': 'ax-row', style: 'gap:10px' }, sevBadge(st.severity),
        h('span', { 'class': 'ax-muted', style: 'font-size:var(--fs-caption);min-width:130px', text: st.stage_label }),
        f ? h('button', { type: 'button', 'class': 'btn btn-ghost', style: 'font-size:var(--fs-body);text-align:left', onclick: function () { openFinding(f); } }, st.title)
          : h('span', { style: 'font-size:var(--fs-body)', text: st.title })));
    });
    return bp('li', '', { 'data-avoid-break': '', style: 'display:flex;flex-direction:column' },
      h('h2', { 'class': 'ax-h2', style: 'padding:14px 16px 0' }, p.headline || 'Related findings'),
      h('p', { 'class': 'ax-muted', style: 'padding:6px 16px 0;font-size:var(--fs-body);max-width:80ch', text: 'An illustrative sequence of related findings. It records no starting account, destination, relationship, ATT&CK technique or break point, so it does not show that anyone can reach administrative control this way.' }),
      ol);
  }
  function viewPaths(sec) {
    var r = R(), m = M(), paths = m.routes, seqs = m.sequences;
    var ev = r.route_evaluation || { state: paths.length ? 'routes' : 'not_evaluated', reason: '' };
    var found = Math.max(paths.length, ev.route_count || 0);
    sec.className = 'ax-view gap-20';
    var HEAD = {
      routes: plural(found, 'evaluated route') + ' to tier-0 control' + (found > paths.length ? ', ' + paths.length + ' listed' : ''),
      not_evaluated: 'Routes to tier-0 control were not evaluated',
      partial: 'Routes to tier-0 control were only partly evaluated',
      evaluated_empty: 'No route to tier-0 control found in the evaluated graph'
    };
    var SUB = {
      routes: 'Privilege-escalation routes from a foothold (ordinary user, guest, user without MFA, third-party app) to tier-0 control, found in the privilege graph. Every hop cites its evidence record and ATT&CK technique.',
      not_evaluated: 'The privilege graph was not built from every collector that feeds it, so there is no evaluation of routes either way.',
      partial: 'Some of the collectors that feed the privilege graph could not be verified. A route list from this run is incomplete.',
      evaluated_empty: 'The privilege graph was built from every collector that feeds it and holds no route from a foothold to tier-0 control.'
    };
    sec.appendChild(vhead('h-paths', HEAD[ev.state] || HEAD.not_evaluated, SUB[ev.state] || SUB.not_evaluated));
    if (paths.length && ev.reason) sec.appendChild(notice('not_verified', 'Partially checked', 'This list of routes is incomplete', ev.reason + ' Other routes may exist.'));
    if (found > paths.length) sec.appendChild(notice('not_verified', 'Not all listed', 'The highest-ranked routes are listed', plural(found - paths.length, 'further route') + ' to tier-0 control ' + (found - paths.length === 1 ? 'was' : 'were') + ' found and ' + (found - paths.length === 1 ? 'is' : 'are') + ' not listed. Close the listed routes and run the audit again to see the rest.'));
    if (!paths.length) {
      if (ev.state === 'not_evaluated') sec.appendChild(emptyFrame('not_verified', 'Not evaluated', 'Routes could not be evaluated', (ev.reason || 'The collectors that feed the privilege graph did not all run.') + (ev.advice ? ' ' + ev.advice : '')));
      else if (ev.state === 'partial') sec.appendChild(emptyFrame('not_verified', 'Partially checked', 'No route found in what was collected', ev.reason + ' This is not the same as no routes.'));
      else sec.appendChild(emptyFrame('pass', 'Evaluated, none found', 'No route from any foothold reaches tier-0 control', 'Checked ' + plural(ev.nodes || 0, 'object') + ' and ' + plural(ev.edges || 0, 'relationship') + ' in the privilege graph. Every collector that feeds it ran.'));
      if (seqs.length) {
        var sl = h('ol', { 'class': 'ax-col', style: 'gap:18px' });
        seqs.forEach(function (p) { sl.appendChild(sequenceItem(p)); });
        sec.appendChild(h('h2', { 'class': 'ax-h2', text: 'Related findings · illustrative, not an evaluated route' }));
        sec.appendChild(sl);
      }
      return;
    }
    var crit = paths.filter(function (p) { return p.severity === 'critical'; }).length, high = paths.filter(function (p) { return p.severity === 'high'; }).length;
    // One change is one cut link: two routes that share it share its evidence record too, two apps of the same name do not.
    var fixes = {}, fixable = paths.filter(function (p) { return p.fix; });
    fixable.forEach(function (p) { var cut = (p.hops || [])[p.break_index] || {}; fixes[p.fix + ' ' + ((cut.evidence || {}).key || '')] = true; });
    var fixCount = Object.keys(fixes).length, unfixed = paths.length - fixable.length;
    var fixNote = [fixable.length > fixCount ? (fixCount === 1 ? 'covers ' : 'cover ') + fixable.length + ' of ' + plural(paths.length, 'listed route') : null,
      unfixed ? unfixed + ' without a recorded single break point' : fixable.length === fixCount ? 'a recorded break point for every listed route' : null].filter(Boolean).join('; ');
    var foot = paths.reduce(function (n, p) { return n + footholdsOf(p); }, 0);
    sec.appendChild(h('div', { 'class': 'ax-strip' },
      statTile('Evaluated routes', String(found), (found > paths.length ? paths.length + ' listed: ' : '') + crit + ' critical, ' + high + ' high', 'bad'),
      statTile('Footholds', String(foot), 'accounts or apps that can start a listed route'),
      statTile('Recorded break points', String(fixCount), fixNote)));
    var kinds = [];
    paths.forEach(function (p) { if (kinds.indexOf(p.foothold) < 0) kinds.push(p.foothold); });
    var chips = h('div', { role: 'group', 'aria-label': 'Filter by foothold', 'data-noprint': '', 'class': 'ax-row', style: 'gap:6px' });
    var list = h('ol', { 'class': 'ax-col' });
    var opts = [{ k: '', label: 'All footholds', count: paths.length }].concat(kinds.map(function (k) {
      var first = paths.filter(function (p) { return p.foothold === k; });
      return { k: k, label: first[0].foothold_label, count: first.length };
    }));
    var chipEls = opts.map(function (o) {
      var c = h('button', { type: 'button', 'class': 'ax-chip foot', 'aria-pressed': S.foot === o.k ? 'true' : 'false' }, o.label, h('span', { 'class': 'cnt', text: String(o.count) }));
      c.addEventListener('click', function () { S.foot = o.k; chipEls.forEach(function (x, i) { x.setAttribute('aria-pressed', opts[i].k === S.foot ? 'true' : 'false'); }); drawList(); });
      chips.appendChild(c);
      return c;
    });
    if (kinds.length > 1) sec.appendChild(chips);
    sec.appendChild(list);
    function pathItem(p, i) {
      var open = S.printing || (S.openPaths[p.id] !== undefined ? S.openPaths[p.id] : i === 0);
      var bodyId = 'pb-' + i;
      var hopsN = (p.hops || []).length;
      var btn = h('button', { type: 'button', 'class': 'ax-path-btn', 'aria-expanded': open ? 'true' : 'false', 'aria-controls': bodyId },
        h('span', { style: 'width:96px;display:flex' }, sevBadge(p.severity)),
        h('span', { 'class': 'ax-col', style: 'gap:2px;flex:1 1 300px;min-width:0' },
          h('span', { 'class': 'ax-path-sum', text: p.headline || p.summary }),
          h('span', { 'class': 'ax-path-meta' }, h('span', { text: p.foothold_label }), h('span', { 'class': 'm', text: p.source }), h('span', { 'aria-hidden': 'true', text: '→' }), h('span', { 'class': 'm', text: p.target }), h('span', { text: '· ' + plural(hopsN, 'hop') }))),
        icon('chevron-down', 18, { cls: 'ax-chev' + (open ? ' open' : '') }));
      var li = bp('li', '', { style: 'display:flex;flex-direction:column' }, h('h2', { style: 'font:inherit;letter-spacing:normal' }, btn));
      if (open) li.appendChild(h('div', { id: bodyId, 'class': 'ax-path-body' + (S.justOpened === p.id ? ' ax-reveal' : '') }, h('p', { 'class': 'ax-path-detail', text: p.summary }), pathFlow(p)));
      btn.addEventListener('click', function () {
        S.openPaths[p.id] = !open; S.justOpened = !open ? p.id : null;
        var next = pathItem(p, i);
        li.parentNode.replaceChild(next, li);
        S.justOpened = null;
        layoutPass(next);
        next.querySelector('.ax-path-btn').focus();
      });
      return li;
    }
    function drawList() {
      clear(list);
      paths.forEach(function (p, i) { if (S.printing || !S.foot || p.foothold === S.foot) list.appendChild(pathItem(p, i)); });
      layoutPass(list);
    }
    drawList();
  }

  // ------------------------------------------------------------------ detection
  function viewDetection(sec) {
    var det = R().detection;
    sec.className = 'ax-view gap-20';
    var counted = det && detKnown(det) && typeof det.score === 'number' ? '. Score ' + det.score + ' is the share enabled among the known signals.' : '.';
    sec.appendChild(vhead('h-detection', 'Detection settings', ['Whether the audit and alerting settings an investigator depends on are enabled. This is configuration evidence, not a test that an attack would be seen. "Not verified" means Auditex could not collect the evidence; it is never counted as off.', det ? detText(det) + counted : null]));
    if (!det) {
      sec.appendChild(emptyFrame('not_selected', 'Not collected', 'Detection signals were not collected in this run', 'This run did not include the collectors that report audit and alerting configuration. Re-run with the full preset to answer this question.'));
      return;
    }
    var sig = det.signals || [], c = det.counts || { on: 0, off: 0, unknown: 0 };
    var known = detKnown(det);
    var strip = h('div', { 'class': 'ax-signals', role: 'img', 'aria-label': c.on + ' on, ' + c.off + ' off, ' + c.unknown + ' not verified', style: 'grid-template-columns:repeat(' + Math.max(1, sig.length) + ', 1fr)' });
    sig.forEach(function (x) { strip.appendChild(h('span', { 'class': x.status, title: x.title + ': ' + (x.status === 'unknown' ? 'not verified' : x.status), text: x.status === 'on' ? '✓' : x.status === 'off' ? '✕' : '?' })); });
    sec.appendChild(h('div', { 'class': 'ax-det-sig' },
      h('span', { 'class': 'ax-num', style: 'font-size:var(--fs-metric)' }, known ? c.on + '/' + known : 'None verified', known ? h('span', { 'class': 'ax-unit', style: 'font-size:var(--fs-body)', text: ' known signals on' }) : null),
      strip,
      h('div', { 'class': 'ax-row ax-det-legend', style: 'gap:4px 16px;font-size:var(--fs-body)' },
        h('span', null, pill('on'), h('strong', { text: String(c.on) })), h('span', null, pill('off'), h('strong', { text: String(c.off) })), h('span', null, pill('unknown'), h('strong', { text: String(c.unknown) })))));
    var order = { off: 0, unknown: 1, on: 2 };
    var cards = h('ul');
    sig.slice().sort(function (a, b) { return order[a.status] - order[b.status]; }).forEach(function (x) {
      cards.appendChild(h('li', { 'class': 'ax-rule', 'data-avoid-break': '' },
        h('details', { 'class': 'ax-sig', open: S.printing },
          h('summary', null, pill(x.status), h('h2', { text: x.title }), h('span', { 'class': 'detail' + (x.status === 'off' ? ' off' : ''), text: x.detail }), icon('chevron-down', 16, { cls: 'ax-chev' })),
          h('p', { 'class': 'why', text: x.why }), h('p', { 'class': 'src', text: x.source }))));
    });
    sec.appendChild(cards);
  }

  // ------------------------------------------------------------------ baselines
  var SEG = { fail: 'background:var(--sev-critical);border:1px solid var(--sev-critical)', accepted: 'background:repeating-linear-gradient(135deg, var(--sev-high) 0 2px, transparent 2px 5px);border:1px solid var(--sev-high)', pass: 'background:var(--ok);border:1px solid var(--ok)', not_assessed: 'background:transparent;border:1px dashed var(--color-neutral-600)' };
  function frameworkCard(f, fi, m) {
    var open = S.printing || !!S.fwOpen[f.key];
    var hid = 'fw-h-' + fi, pid = 'fw-p-' + fi;
    var c = f.counts;
    var bar = h('div', { role: 'img', 'aria-label': f.label + ': ' + c.fail + ' fail, ' + c.accepted + ' accepted risk, ' + c.pass + ' pass, ' + c.not_assessed + ' not assessed', 'class': 'ax-stack', style: 'height:8px' });
    ['fail', 'accepted', 'pass', 'not_assessed'].forEach(function (k) { if (c[k]) bar.appendChild(h('span', { style: 'width:' + pct(c[k], f.total) + ';' + SEG[k] })); });
    if (!f.total) bar.appendChild(h('span', { style: 'flex:1;' + SEG.not_assessed }));
    var legend = h('div', { 'class': 'ax-fw-legend' });
    ['fail', 'accepted', 'pass', 'not_assessed'].forEach(function (k) { if (c[k] || S.printing) legend.appendChild(h('span', null, pill(k), h('strong', { text: String(c[k]) }))); });
    var toggle = h('button', { type: 'button', 'class': 'btn btn-secondary', 'data-noprint': '', 'aria-expanded': open ? 'true' : 'false', 'aria-controls': pid }, open ? 'Hide controls' : 'View ' + plural(f.total, 'control'));
    var card = bp('section', '', { 'aria-labelledby': hid, style: 'display:flex;flex-direction:column' },
      h('div', { 'class': 'ax-fw-head' },
        h('div', { 'class': 'ax-col', style: 'min-width:0' },
          h('h2', { id: hid, 'class': 'ax-h2', text: f.label }),
          h('span', { 'class': 'ax-muted ax-clip', style: 'font-size:var(--fs-caption)', title: f.version || null, text: (f.assessed < f.total || S.printing ? f.assessed + ' of ' + f.total + ' assessed · ' : '') + f.version })),
        bar, legend,
        toggle));
    toggle.addEventListener('click', function () {
      // Only this framework is rebuilt; the other cards and the Secure Score section stay as they are.
      S.fwOpen[f.key] = !open;
      var next = frameworkCard(f, fi, m);
      card.parentNode.replaceChild(next, card);
      layoutPass(next);
      var again = next.querySelector('[aria-controls="' + pid + '"]');
      if (again) again.focus();
    });
    if (open) {
      var ul = h('ul');
      f.controls.forEach(function (ct) {
        var exact = (ct.finding_ids || []).length === 1 && ct.linked === 1 ? m.findings.filter(function (x) { return x.id === ct.finding_ids[0]; })[0] : null;
        var link;
        if (exact) {
          link = h('button', { type: 'button', 'class': 'btn btn-ghost', style: 'font-size:var(--fs-body);padding:2px 4px', onclick: function () { openFinding(exact); } }, 'Open finding ' + exact.n + ' →');
        } else if (ct.linked > 0) {
          // Only framework browsing is possible here, and the label says so rather than implying a filter by control.
          var inFw = !!m.fwKeys[f.key];
          link = h('button', { type: 'button', 'class': 'btn btn-ghost', style: 'font-size:var(--fs-body);padding:2px 4px', onclick: function () { clearFilters(); go('findings', { fw: inFw ? f.key : '', q: inFw ? '' : ct.id, limit: 20 }); } },
            (inFw ? 'Browse all ' + f.short + ' findings (' + plural(ct.linked, 'finding') + ' linked here) →' : 'Search findings for ' + ct.id + ' (' + plural(ct.linked, 'finding') + ' linked) →'));
        } else {
          link = h('span', { 'class': 'ax-muted', text: '—' });
        }
        ul.appendChild(h('li', { 'class': 'ax-ctrl ax-rule' },
          h('span', { 'class': 'ax-mono', 'data-label': 'Control', style: 'flex:0 0 150px;font-size:var(--fs-caption);padding-top:2px;word-break:break-all', text: ct.id }),
          h('span', { 'class': 'ax-col', 'data-label': 'Requirement', style: 'flex:1 1 300px;gap:2px;font-size:var(--fs-body);min-width:0;overflow-wrap:anywhere' }, h('span', { text: ct.title }), ct.note ? h('span', { 'class': 'ax-muted', style: 'font-size:var(--fs-caption)', text: ct.note }) : null),
          h('span', { 'data-label': 'Status', style: 'flex:0 0 130px' }, pill(ct.status)),
          h('span', { 'data-label': 'Evidence', style: 'flex:0 0 150px;font-size:var(--fs-body)' }, link)));
      });
      card.appendChild(h('div', { id: pid, 'class': 'ax-table' + (S.printing ? '' : ' ax-reveal'), 'data-wide-need': String(tableNeed([150, 300, 130, 150], 14, 16)), style: 'border-top:1px solid var(--color-divider)' },
        h('div', { 'class': 'ax-thead', 'aria-hidden': 'true', style: 'padding:8px 16px' }, h('span', { 'data-fw': f.label, style: 'flex:0 0 150px', text: 'Control' }), h('span', { style: 'flex:1 1 300px', text: 'Requirement' }), h('span', { style: 'flex:0 0 130px', text: 'Status' }), h('span', { style: 'flex:0 0 150px', text: 'Evidence' })),
        ul));
    }
    return card;
  }
  function viewBaselines(sec) {
    var b = R().baselines, m = M();
    sec.className = 'ax-view gap-0';
    sec.appendChild(vhead('h-baselines', 'Baseline alignment', 'Each control is fail, accepted risk, pass or not assessed. Not assessed means Auditex reports no verdict: its evidence was missing in this run, or the control covers more than a tenant audit can see. The note on each row says which.'));
    if (!b || (!(b.frameworks || []).length && !b.secure)) {
      sec.appendChild(emptyFrame('not_assessed', null, 'Not enough coverage to assess any framework', 'Showing a percentage here would imply controls were checked that were not.'));
      return;
    }
    (b.frameworks || []).forEach(function (f, fi) { sec.appendChild(frameworkCard(f, fi, m)); });
    var ss = b.secure;
    var ssSec = h('section', { 'aria-labelledby': 'h-ss', 'class': 'ax-col ax-ss' },
      h('div', { 'class': 'ax-vhead' }, h('h2', { id: 'h-ss', 'class': 'ax-h2', text: 'Secure Score against evidence' }),
        about('Microsoft’s own score next to whether Auditex’s evidence agrees. Disagreements are where a dashboard looks better, or worse, than the evidence.', 'About this table')));
    if (ss) {
      var rows = ss.rows || [];
      ssSec.appendChild(h('div', { 'class': 'ax-row', style: 'gap:10px 28px;align-items:baseline' },
        h('span', { 'class': 'ax-num', style: 'font-size:var(--fs-metric)' }, fmtNum(ss.pct) + '%', h('span', { 'class': 'ax-unit', style: 'font-size:var(--fs-body)', text: ' Secure Score · ' + fmtNum(ss.cur) + ' / ' + fmtNum(ss.max) })),
        h('span', { style: 'font-size:var(--fs-body)' }, 'Auditex agrees on ', h('strong', { text: String(ss.agree) }), ', disagrees on ', h('strong', { text: String(ss.disagree) }), ', cannot assess ', h('strong', { text: String(ss.na) }), ' of ' + plural(rows.length, 'mapped control'))));
      var ul2 = h('ul');
      rows.forEach(function (row) {
        ul2.appendChild(h('li', { 'class': 'ax-ss-row ax-rule' + (row.highlight ? ' hl' : '') },
          h('span', { 'class': 'ax-col', 'data-label': 'Secure Score control', style: 'flex:1 1 280px;gap:1px;min-width:0;overflow-wrap:anywhere' }, h('span', { style: 'font-size:var(--fs-body);font-weight:500', text: row.title }), h('span', { 'class': 'ax-mono ax-muted', style: 'font-size:var(--fs-caption)', text: row.id })),
          h('span', { 'class': 'ax-col', 'data-label': 'Microsoft', style: 'flex:0 0 150px;gap:4px;font-size:var(--fs-caption)' },
            h('span', null, h('strong', { 'class': 'ax-mono', text: fmtNum(row.score) }), ' / ' + fmtNum(row.max) + ' · ' + row.ms_status),
            h('span', { 'class': 'ax-ss-bar', 'aria-hidden': 'true' }, h('span', { style: 'width:' + Math.max(0, Math.min(100, row.pct)) + '%' }))),
          h('span', { 'data-label': 'Auditex', style: 'flex:0 0 110px' }, pill(row.verdict)),
          h('span', { 'data-label': 'Why', style: 'flex:1 1 260px;font-size:var(--fs-body);text-wrap:pretty;min-width:0;overflow-wrap:anywhere', text: row.note })));
      });
      ssSec.appendChild(h('div', { 'class': 'ax-table', 'data-wide-need': String(tableNeed([280, 150, 110, 260], 14, 14)), style: 'border:1px solid var(--color-divider)' },
        h('div', { 'class': 'ax-thead', 'aria-hidden': 'true' }, h('span', { style: 'flex:1 1 280px', text: 'Secure Score control' }), h('span', { style: 'flex:0 0 150px', text: 'Microsoft' }), h('span', { style: 'flex:0 0 110px', text: 'Auditex' }), h('span', { style: 'flex:1 1 260px', text: 'Why' })),
        ul2));
    } else {
      ssSec.appendChild(bp('div', 'dashed ax-row', { style: 'padding:18px 20px;gap:10px' }, pill('not_verified'), h('span', { style: 'font-size:var(--fs-body)', text: b.secure_missing || 'Secure Score was not collected in this run.' })));
    }
    sec.appendChild(ssSec);
  }

  // ------------------------------------------------------------------ access
  function viewAccess(sec) {
    var r = R(), cov = r.coverage || {};
    sec.className = 'ax-view';
    var how = null;
    var live365 = r.platform === 'm365' && r.mode !== 'offline';
    if (r.mode === 'offline') {
      how = 'This run replayed a saved sample' + (r.platform_label ? ' for ' + r.platform_label : '') + ', and no tenant was contacted. The answers above describe the replay; they are not observations of calls to a tenant.';
    } else if (live365 && writeState(r) === 'none') {
      how = 'Auditex reads with GET requests and Get-* cmdlets, and with POST in two places where Microsoft offers no GET: Microsoft Graph batches (/$batch), which carry only GET requests, and the Power Platform tenant settings. Graph metadata and settings only: inbox rules are read as rule definitions and sharing links as link metadata. Secrets are recorded as expiry dates, never values.' + (contentState(r) === 'none' ? ' Message bodies and file contents are not requested (see the content-read answer above).' : '');
    } else if (writeState(r) === 'none') {
      how = 'No writes were recorded for ' + (r.platform_label || 'this provider') + '. The read methods are named in the run bundle, not here.';
    }
    sec.appendChild(vhead('h-access', 'Access and data handling', ['“Observed” answers rest on the audit log of the calls this run made (api-inventory.json). “Declared” answers are what the run states about itself (data-handling.json); no log of its calls confirms them.', how]));
    var grid = h('ul', { 'class': 'ax-strip' });
    (r.assertions || []).forEach(function (a) {
      grid.appendChild(h('li', { 'class': 'ax-assert' }, h('span', { style: 'font-size:var(--fs-caption)', text: a.q }),
        h('span', { 'class': 'ax-row', style: 'gap:10px' }, h('span', { 'class': 'a' + (a.status === 'fail' ? ' bad' : a.status === 'pass' ? '' : ' unk'), text: a.a }), pill(a.status, a.pill)),
        h('span', { 'class': 'ax-mono ax-muted ax-clip', style: 'font-size:var(--fs-caption)', title: a.src, text: a.src })));
    });
    sec.appendChild(grid);
    var nv = cov.not_verified || 0, ns = cov.not_selected || 0;
    var rows = (r.collectors || []).map(function (c, i) { return { c: c, i: i }; }).sort(function (a, b) { return (a.c.status === 'verified') - (b.c.status === 'verified') || a.i - b.i; });
    var ul = h('ul');
    rows.forEach(function (x) {
      var c = x.c;
      var perms = h('span', { 'class': 'ax-row', 'data-label': 'Read permissions', style: 'flex:1 1 280px;gap:0 12px;align-items:flex-start;min-width:0' });
      (c.permissions || []).forEach(function (p) { perms.appendChild(h('span', { 'class': 'ax-perm', text: p })); });
      if (!(c.permissions || []).length) perms.appendChild(h('span', { 'class': 'ax-muted', style: 'font-size:var(--fs-caption)', text: r.platform === 'm365' ? 'No Graph permission (command-line or offline source)' : 'No permission list recorded for this collector' }));
      ul.appendChild(h('li', { 'class': 'ax-coll ax-rule' },
        h('span', { 'class': 'ax-mono', 'data-label': 'Collector', style: 'flex:0 0 170px;font-size:var(--fs-caption);padding-top:2px;word-break:break-all', text: c.collector }),
        h('span', { 'class': 'ax-col', 'data-label': 'Status', style: 'flex:0 0 200px;gap:3px;align-items:flex-start;min-width:0' }, pill(c.status), c.status !== 'verified' ? h('span', { 'class': 'ax-muted', style: 'font-size:var(--fs-caption)', text: c.reason }) : (c.limitations || []).length ? h('span', { 'class': 'ax-muted', style: 'font-size:var(--fs-caption)', text: 'Not read: ' + c.limitations.join('; ') }) : null),
        perms,
        h('span', { 'class': 'ax-muted', 'data-label': 'What it reads', style: 'flex:1 1 240px;font-size:var(--fs-caption);min-width:0;overflow-wrap:anywhere', text: c.description })));
    });
    sec.appendChild(h('section', { 'aria-labelledby': 'h-coll', 'class': 'ax-col', style: 'gap:10px' },
      h('h2', { id: 'h-coll', 'class': 'ax-h2', text: 'Collectors' }),
      h('p', { 'class': 'ax-muted', style: 'font-size:var(--fs-body)', text: (cov.verified || 0) + ' verified' + (nv ? ', ' + nv + ' not verified' : '') + (ns ? ', ' + ns + ' not selected' : '') + '.' + (nv ? ' Those not verified are listed first, with the reason.' : '') }),
      h('div', { 'class': 'ax-table', 'data-wide-need': String(tableNeed([170, 200, 280, 240], 14, 14)), style: 'border:1px solid var(--color-divider)' },
        h('div', { 'class': 'ax-thead', 'aria-hidden': 'true' }, h('span', { style: 'flex:0 0 170px', text: 'Collector' }), h('span', { style: 'flex:0 0 200px', text: 'Status' }), h('span', { style: 'flex:1 1 280px', text: 'Read permissions' }), h('span', { style: 'flex:1 1 240px', text: 'What it reads' })),
        ul)));
  }

  // ------------------------------------------------------------------ compare
  function runLine(run) {
    return (run.run_id || run.run_name) + ' · created ' + run.label + (run.as_of ? ' · evidence as of ' + run.as_of : '');
  }
  function verifyLine(run, classified) {
    if (!classified) return 'Bundle check not run for this pair';
    if (run.problem) return 'Bundle check failed: ' + String(run.problem).replace(/_/g, ' ');
    if (run.verified) return 'Bundle check passed (hash manifest verified)';
    if (run.integrity === 'absent') return 'Bundle unverified (hash manifest absent)';
    return 'Bundle check: ' + (run.integrity || 'unknown');
  }
  function viewCompare(sec) {
    var c = RAW.compare;
    sec.className = 'ax-view';
    // A single run has no comparison to print; the on-screen instructions for adding a second run stay on screen only.
    if (!c && S.printing) return;
    sec.appendChild(vhead('h-compare', 'Comparison of two runs'));
    if (!c) {
      sec.appendChild(bp('div', 'dashed ax-empty', null, h('strong', { text: 'Only one run of this tenant is loaded' }),
        h('p', null, 'Generate the explorer with a previous run to compare: ', h('span', { 'class': 'ax-cli', text: 'auditex report explorer <run> --compare <previous-run>' }))));
      return;
    }
    var a = c.a, b = c.b, cls = !!c.classified;
    var findingsUnavailable = c.findings_unavailable || {};
    var findingsComparable = a.findings != null && b.findings != null;
    var findingTotal = function (run) { return run.findings == null ? 'Findings unavailable' : plural(run.findings, 'finding'); };
    var comparable = typeof a.score === 'number' && typeof b.score === 'number';
    var diff = comparable ? b.score - a.score : null;
    var line = !comparable ? 'Score comparison unavailable.' : (diff < 0 ? 'Score down ' + plural(-diff, 'point') + '.' : diff > 0 ? 'Score up ' + plural(diff, 'point') + '.' : 'Score unchanged.');
    line += ' ' + (c.paths_note || '');
    // The pair is named in full whichever run the header has selected.
    var open = RUNS[S.run] || {};
    var inPair = open.run_name === a.run_name || open.run_name === b.run_name;
    var pairCell = function (k, run) {
      return h('div', { 'class': 'ax-cmp-cell' },
        h('span', { 'class': 'ax-kicker muted', text: k }),
        h('span', { 'class': 'ax-mono', style: 'font-size:var(--fs-body)', text: runLine(run) }),
        h('span', { 'class': 'ax-mono ax-muted', style: 'font-size:var(--fs-caption)', text: 'folder ' + run.run_name }),
        h('span', { 'class': 'ax-row', style: 'gap:12px' }, sevBadge(run.grade, true), h('span', { 'class': 'ax-num', style: 'font-size:var(--fs-lead)', text: fmtNum(run.score) })),
        h('span', { 'class': 'ax-mono ax-muted', style: 'font-size:var(--fs-caption)', text: findingTotal(run) + ' · ' + verifyLine(run, cls || !!run.integrity) }));
    };
    var plate = bp('div', 'ax-plate', { style: 'grid-template-columns:repeat(auto-fit, minmax(min(100%, 260px), 1fr))' },
      pairCell(c.dated ? 'Earlier run' : 'First listed run', a), pairCell(c.dated ? 'Later run' : 'Last listed run', b),
      h('div', { 'class': 'ax-cmp-cell', style: 'justify-content:center;gap:6px' },
        h('span', { 'class': 'ax-kicker', text: 'Risk grade change' }),
        h('span', { 'class': 'ax-num', style: 'font-size:var(--fs-metric);line-height:1.15', text: (SEV_LABEL[a.grade] || SEV_LABEL.unknown) + ' ' + fmtNum(a.score) + ' → ' + (SEV_LABEL[b.grade] || SEV_LABEL.unknown) + ' ' + fmtNum(b.score) }),
        h('span', { style: 'font-size:var(--fs-body)', text: line })));
    Array.prototype.forEach.call(plate.querySelectorAll('.ax-cmp-cell'), function (el, i) { if (i) el.classList.add('cell-sep'); });
    var notes = [];
    if (!c.dated) notes.push(bp('div', 'dashed', { style: 'padding:10px 14px;font-size:var(--fs-body)' }, pill('not_verified', 'Order not dated'), ' At least one of these runs records no creation time with a time zone, so “before” and “after” follow the order the runs were given, not a recorded chronology.'));
    if (!inPair) notes.push(bp('div', 'dashed', { style: 'padding:10px 14px;font-size:var(--fs-body)' }, 'The run open in the header (' + (open.run_id || open.run_name) + ') is not part of this comparison. The comparison always covers the two runs named below.'));
    if (c.blocked) notes.push(bp('div', 'dashed', { role: 'status', style: 'padding:10px 14px;font-size:var(--fs-body)' }, pill('fail', 'Pair blocked'), ' ' + c.blocked.text));
    if (!findingsComparable) {
      var missingSources = [];
      if (findingsUnavailable.a) missingSources.push('the ' + (c.dated ? 'earlier' : 'first listed') + ' run (' + findingsUnavailable.a + ')');
      if (findingsUnavailable.b) missingSources.push('the ' + (c.dated ? 'later' : 'last listed') + ' run (' + findingsUnavailable.b + ')');
      notes.push(bp('div', 'dashed', { style: 'padding:10px 14px;font-size:var(--fs-body)' }, pill('not_assessed', 'Findings comparison unavailable'), ' The findings source is unavailable for ' + missingSources.join(' and ') + '.'));
    } else if (!cls) notes.push(bp('div', 'dashed', { style: 'padding:10px 14px;font-size:var(--fs-body)' }, pill('not_assessed', 'Not classified'), ' The comparison rules were not available for this pair, so only what differs is shown: a finding missing from the later run is not called resolved, and one missing from the earlier run is not called new.'));
    add(sec, notes);
    sec.appendChild(plate);
    // An unknown severity has no place on the scale, so a change from or to it is neither higher nor lower.
    var direction = function (f) {
      if (f.severity === 'unknown' || f.to_severity === 'unknown') return 'Not comparable';
      return SEVS.indexOf(f.to_severity) < SEVS.indexOf(f.severity) ? 'Raised' : 'Lowered';
    };
    var moved = function (way) { return c.changed.filter(function (f) { return direction(f) === way; }).length; };
    var unranked = moved('Not comparable');
    var tiles = !findingsComparable ? [] : cls ? [
      statTile('Resolved', String(c.resolved.length), 'gone and reassessed in the later run', c.resolved.length ? 'good' : null),
      statTile('Not reassessed', String(c.not_reassessed.length), 'gone, but the later run could not check them'),
      statTile('New', String(c.added.length), 'raised now, assessable before', c.added.length ? 'bad' : null),
      statTile('Newly assessed', String(c.newly_assessed.length), 'raised now, not assessable before')
    ] : [
      statTile('Absent from later run', String(c.absent_later.length), 'not a resolution'),
      statTile('Absent from earlier run', String(c.absent_earlier.length), 'not a regression')
    ];
    if (findingsComparable) tiles = tiles.concat([
      statTile('Severity changed', String(c.changed.length), moved('Raised') + ' higher, ' + moved('Lowered') + ' lower' + (unranked ? ', ' + unranked + ' not comparable' : '')),
      statTile('Status changed', String(c.status_changes.length), 'same severity'),
      statTile('Findings', a.findings + ' → ' + b.findings, c.dated ? 'earlier → later' : 'first listed → last listed')]);
    tiles = tiles.concat([
      statTile('Evaluated routes', c.paths_before + ' → ' + c.paths_after, 'routes to tier-0'),
      statTile('Detection', fmtNum(c.det_before) + ' → ' + fmtNum(c.det_after), 'share enabled among known signals')]);
    sec.appendChild(h('div', { 'class': 'ax-strip' }, tiles));
    if (c.det_before_note || c.det_after_note) sec.appendChild(h('p', { 'class': 'ax-muted', style: 'font-size:var(--fs-caption)', text: (c.dated ? 'Detection, earlier: ' : 'Detection, first listed: ') + (c.det_before_note || 'not collected') + (c.dated ? '. Later: ' : '. Last listed: ') + (c.det_after_note || 'not collected') + '.' }));
    if (!findingsComparable) return;
    var maxRow = Math.max.apply(null, [1].concat(c.rows.map(function (r) { return Math.max(r.before, r.after); })));
    var cols = cls
      ? [['Before', 'before'], ['Resolved', 'resolved'], ['Not reassessed', 'not_reassessed'], ['New', 'added'], ['Newly assessed', 'newly_assessed'], ['Moved in', 'moved_in'], ['Moved out', 'moved_out'], ['After', 'after']]
      : [['Before', 'before'], ['Absent later', 'absent_later'], ['Absent earlier', 'absent_earlier'], ['Moved in', 'moved_in'], ['Moved out', 'moved_out'], ['After', 'after']];
    if (cls && c.rows.some(function (r) { return r.other_absent_later; })) cols.splice(3, 0, ['Other absent later', 'other_absent_later']);
    if (cls && c.rows.some(function (r) { return r.other_absent_earlier; })) cols.splice(-3, 0, ['Other absent earlier', 'other_absent_earlier']);
    var table = h('div', { role: 'table', 'class': 'ax-table ax-cmp-table', 'data-wide-need': String(110 + cols.length * 64 + 80 + (cols.length + 1) * 10 + 30), 'aria-label': 'Findings by severity: before, every way a finding left or entered the band, and after', style: 'border:1px solid var(--color-divider);--cmp-n:' + cols.length },
      h('div', { role: 'row', 'class': 'ax-cmp-row head' }, [h('span', { role: 'columnheader', text: 'Severity' })].concat(cols.map(function (col) { return h('span', { role: 'columnheader', text: col[0] }); })), h('span', { role: 'columnheader', 'class': 'ax-pair-col', text: 'Before / after' })));
    c.rows.forEach(function (r) {
      var cells = cols.map(function (col) {
        var v = r[col[1]] || 0;
        var sign = col[1] === 'moved_in' || col[1] === 'added' || col[1] === 'newly_assessed' || col[1].endsWith('absent_earlier') ? '+' : col[1] === 'before' || col[1] === 'after' ? '' : '−';
        return h('span', { role: 'cell', 'data-label': col[0], style: col[1] === 'after' ? 'font-weight:700' : null, text: v && sign ? sign + v : String(v) });
      });
      table.appendChild(h('div', { role: 'row', 'class': 'ax-cmp-row ax-rule' }, h('span', { role: 'cell' }, sevBadge(r.severity)), cells,
        h('span', { role: 'cell', 'aria-hidden': 'true', 'class': 'ax-pair ax-pair-col' }, h('span', { 'class': 'b', style: 'width:' + (100 * r.before / maxRow).toFixed(1) + '%' }), h('span', { 'class': 'a', style: 'width:' + (100 * r.after / maxRow).toFixed(1) + '%' }))));
    });
    sec.appendChild(h('section', { 'aria-labelledby': 'h-cmpsev', 'class': 'ax-col', style: 'gap:10px' }, h('div', { 'class': 'ax-vhead' }, h('h2', { id: 'h-cmpsev', 'class': 'ax-h2', text: 'By severity' }), about('Before − findings that left the later run − findings that moved out + findings that entered + findings that moved in = After. Moved in and out are findings present in both runs whose severity changed.', 'About this table')), table));
    var listSec = function (id, title, rows, status, label, strike, emptyText, why) {
      if (!rows.length) return bp('section', 'dashed', { 'aria-labelledby': id, style: 'display:flex;flex-direction:column' }, h('h2', { id: id, 'class': 'ax-h2', style: 'padding:14px 16px 4px', text: title + ' · 0' }), h('p', { style: 'padding:0 16px 14px;font-size:var(--fs-body)', text: emptyText }));
      var ul = h('ul');
      rows.forEach(function (f) {
        ul.appendChild(h('li', { 'class': 'ax-list-row' },
          h('span', { style: 'width:92px;display:flex' }, sevBadge(f.severity)),
          h('span', { 'class': 'ax-col', style: 'flex:1 1 200px;min-width:0' },
            h('span', { 'class': strike ? 'ax-strike' : null, style: strike ? null : 'font-size:var(--fs-body);font-weight:500', text: f.title }),
            h('span', { 'class': 'ax-mono ax-muted ax-break', style: 'font-size:var(--fs-caption)', text: (f.id || '') + (f.object ? ' · ' + f.object : '') }),
            why && f.reason_text ? h('span', { 'class': 'ax-muted', style: 'font-size:var(--fs-caption)', text: f.reason_text + ' (' + f.reason + ')' }) : null),
          pill(status, label)));
      });
      return bp('section', '', { 'aria-labelledby': id, style: 'display:flex;flex-direction:column' }, h('h2', { id: id, 'class': 'ax-h2', style: 'padding:14px 16px 8px', text: title + ' · ' + rows.length }), ul);
    };
    var moveSec = function () {
      if (!c.changed.length) return bp('section', 'dashed', { 'aria-labelledby': 'h-chg', style: 'display:flex;flex-direction:column' }, h('h2', { id: 'h-chg', 'class': 'ax-h2', style: 'padding:14px 16px 4px', text: 'Severity changed · 0' }), h('p', { style: 'padding:0 16px 14px;font-size:var(--fs-body)', text: 'No finding present in both runs changed severity.' }));
      var ul = h('ul');
      c.changed.forEach(function (f) {
        ul.appendChild(h('li', { 'class': 'ax-col', style: 'gap:6px;padding:10px 16px;border-top:1px solid var(--color-divider)' },
          h('span', { style: 'font-size:var(--fs-body);font-weight:500' }, f.title + ' ', h('span', { 'class': 'ax-mono ax-muted', style: 'font-size:var(--fs-caption);font-weight:400', text: (f.id || '') + (f.object ? ' · ' + f.object : '') })),
          h('span', { 'class': 'ax-row', style: 'gap:8px' }, h('span', { 'class': 'ax-muted', style: 'font-size:var(--fs-caption)', text: 'Earlier' }), sevBadge(f.severity), h('span', { 'class': 'ax-sr', text: 'changed to' }), icon('arrow-right', 16), h('span', { 'class': 'ax-muted', style: 'font-size:var(--fs-caption)', text: 'Later' }), sevBadge(f.to_severity), h('span', { 'class': 'ax-muted', style: 'font-size:var(--fs-caption)', text: direction(f) }))));
      });
      return bp('section', '', { 'aria-labelledby': 'h-chg', style: 'display:flex;flex-direction:column' }, h('h2', { id: 'h-chg', 'class': 'ax-h2', style: 'padding:14px 16px 8px', text: 'Severity changed · ' + c.changed.length }), ul);
    };
    var statusSec = function () {
      if (!c.status_changes.length) return null;
      var ul = h('ul');
      c.status_changes.forEach(function (f) {
        ul.appendChild(h('li', { 'class': 'ax-col', style: 'gap:4px;padding:10px 16px;border-top:1px solid var(--color-divider)' },
          h('span', { style: 'font-size:var(--fs-body);font-weight:500' }, f.title + ' ', h('span', { 'class': 'ax-mono ax-muted', style: 'font-size:var(--fs-caption);font-weight:400', text: f.id || '' })),
          h('span', { 'class': 'ax-muted', style: 'font-size:var(--fs-body)', text: 'Earlier status ' + f.status + ' → later status ' + f.to_status })));
      });
      return bp('section', '', { 'aria-labelledby': 'h-sts', style: 'display:flex;flex-direction:column' }, h('h2', { id: 'h-sts', 'class': 'ax-h2', style: 'padding:14px 16px 8px', text: 'Status changed · ' + c.status_changes.length }), ul);
    };
    var left, right;
    if (cls) {
      left = h('div', { 'class': 'ax-col', style: 'gap:22px' },
        listSec('h-res', 'Resolved', c.resolved, 'pass', 'Resolved', true, 'No finding was verified as resolved.'),
        listSec('h-nre', 'Not reassessed', c.not_reassessed, 'not_assessed', 'Not reassessed', false, 'Every finding missing from the later run was reassessed there.', true));
      right = h('div', { 'class': 'ax-col', style: 'gap:22px' },
        listSec('h-new', 'New', c.added, 'added', 'New', false, 'No new findings.'),
        listSec('h-nas', 'Newly assessed', c.newly_assessed, 'not_assessed', 'Newly assessed', false, 'No finding is newly assessed.', true), moveSec(), statusSec());
    } else {
      left = h('div', { 'class': 'ax-col', style: 'gap:22px' }, listSec('h-abl', 'Absent from the later run', c.absent_later, 'not_assessed', 'Absent', false, 'Every finding of the earlier run is also in the later run.'));
      right = h('div', { 'class': 'ax-col', style: 'gap:22px' }, listSec('h-abe', 'Absent from the earlier run', c.absent_earlier, 'not_assessed', 'Absent', false, 'Every finding of the later run is also in the earlier run.'), moveSec(), statusSec());
    }
    sec.appendChild(h('div', { 'class': 'ax-grid', style: 'grid-template-columns:repeat(auto-fit, minmax(min(100%, 380px), 1fr))' }, left, right));
  }

  // ------------------------------------------------------------------ render loop
  var RENDER = { overview: viewOverview, findings: viewFindings, paths: viewPaths, detection: viewDetection, baselines: viewBaselines, access: viewAccess, compare: viewCompare };
  function activityNote(r) {
    var writes = writeState(r), reads = contentState(r);
    var uncertain = writes === 'none' && r.data_handling.read_only === false;
    if (writes === 'none' && !uncertain && reads === 'none') return 'The run reports no tenant writes and no reads of mail or file contents.';
    var writeNote = writes === 'wrote' ? 'The run reports writes to the tenant.' : 'Write activity was not recorded.';
    if (writes === 'none') writeNote = uncertain ? 'The run could not confirm read-only access.' : 'The run reports no tenant writes.';
    var readNote = reads === 'none' ? 'The run reports no reads of mail or file contents.'
      : reads === 'read' ? 'The run reports reading mail or file contents.' : 'Content reads were not recorded.';
    return writeNote + ' ' + readNote;
  }
  function renderCover() {
    var cover = clear(document.getElementById('ax-cover'));
    cover.hidden = !S.printing;
    if (!S.printing) return;
    var r = R(), m = M();
    var total = m.findings.length;
    var detailed = m.findings.filter(function (f) { return f.severity === 'critical' || f.severity === 'high'; }).length;
    var lost = findingsUnavailable(r);
    var shown = lost ? findingsLostText(r) : plural(total, 'finding') + ' listed.';
    if (!lost && detailed) shown += ' Details appear for ' + plural(detailed, 'critical or high-severity finding') + '.';
    if (!lost && total) shown += ' Proof labels show whether the cited records were found.';
    add(cover, [h('span', { 'class': 'ax-kicker', text: 'Private print · local profile' }),
      h('h1', { text: ((r.meta || {}).display_name || r.tenant || 'Tenant') + ' · security audit evidence' }),
      h('p', { text: 'Run ' + (r.run_id || r.run_name) + (r.run_id && r.run_id !== r.run_name ? ' (folder ' + r.run_name + ')' : '') + ' · created ' + r.collected_label + ' · ' + r.mode_label + ' · ' + (RAW.generator || 'Auditex') }),
      h('p', null, h('strong', { text: 'Names and identifiers are unmasked. ' }), 'Keep this copy inside your organisation. For a customer, use ', h('code', { text: 'auditex report customer-pack' }), '.'),
      h('p', { text: 'This copy covers the whole selected run. Screen filters do not apply. ' + shown }),
      h('p', { text: activityNote(r) + ' These statements rely on the run\u2019s own records. Missing entries leave activity unknown.' })]);
  }
  function renderAll(animate) {
    if (pendingFind) { clearTimeout(pendingFind); pendingFind = null; }
    // A full redraw detaches the previous findings view and its callbacks.
    CARDS = {}; findingsHook = null; findingsLayout = null;
    DOC.setAttribute('data-theme', S.printing ? 'light' : S.theme);
    renderChrome();
    renderCover();
    VIEWS.forEach(function (v) {
      var sec = document.getElementById('view-' + v);
      var show = S.printing || v === S.view;
      sec.hidden = !show;
      clear(sec);
      if (!show) return;
      RENDER[v](sec);
      if (S.printing && !sec.firstChild) { sec.hidden = true; return; }   // an empty section takes no page
      if (animate && !S.printing) sec.classList.add('ax-anim-in');
    });
    measure();
  }
  function measure() {
    layoutPass(document, {
      read: function () { return { w: ROOT.getBoundingClientRect().width, mw: MAIN.getBoundingClientRect().width }; },
      write: function (m) {
        // The width of the window says nothing about the paper, which has its own rules.
        var narrow = !S.printing && m.w > 0 && m.w < 760;
        if (narrow !== S.narrow) { S.narrow = narrow; ROOT.classList.toggle('ax-narrow', narrow); }
        // Leave room for the list as well as the 400px pane. A tablet can still show the sortable headings.
        var inlineDetails = !S.printing && m.mw > 0 && m.mw < 980;
        if (inlineDetails !== S.inlineDetails) {
          S.inlineDetails = inlineDetails;
          if (S.view === 'findings' && !S.printing && findingsLayout) findingsLayout();
        }
        ROOT.classList.toggle('ax-compact', m.mw > 0 && m.mw < 600);
      }
    });
  }
  // Resize bursts run one measurement per frame, not one per event.
  var measureQueued = false;
  function measureSoon() {
    if (measureQueued) return;
    if (!window.requestAnimationFrame) { measure(); return; }
    measureQueued = true;
    window.requestAnimationFrame(function () { measureQueued = false; measure(); });
  }

  // ------------------------------------------------------------------ wiring
  Array.prototype.forEach.call(document.querySelectorAll('#ax-nav button[data-view]'), function (b) {
    b.addEventListener('click', function () { go(b.getAttribute('data-view')); });
  });
  document.getElementById('ax-run').addEventListener('change', function (e) {
    S.run = Number(e.target.value) || 0;
    S.open = null; S.limit = 20; S.openPaths = {}; S.hop = {}; S.foot = ''; S.fwOpen = {}; S.back = null;
    clearFilters();
    renderAll(true);
  });
  document.getElementById('ax-theme').addEventListener('click', function () {
    S.theme = S.theme === 'dark' ? 'light' : 'dark';
    DOC.setAttribute('data-theme', S.theme);
    renderChrome();
  });
  // Printing is a view of the whole selected run (S.printing makes filtered(), findingCard, pathFlow and the path list ignore
  // on-screen narrowing), so the page button and the browser's own print command prepare the same document. Nothing the
  // operator set is overwritten, which is why ending the print needs only a re-render.
  function beginPrint() {
    if (S.printing) return true;
    S.printing = true;
    ROOT.classList.toggle('ax-printing', true);   // before the theme changes: a colour transition would reach the paper half way
    try { renderAll(false); return true; } catch (e) { endPrint(); return false; }
  }
  function endPrint() {
    if (!S.printing) return;
    S.printing = false;
    renderAll(false);
    ROOT.classList.toggle('ax-printing', false);
  }
  document.getElementById('ax-print').addEventListener('click', function () {
    if (!beginPrint()) return;
    try {
      if (typeof window.print !== 'function') throw new Error('print unavailable');
      window.print();
    } catch (e) { endPrint(); return; }
    // Some browsers neither block in print() nor fire afterprint when the dialogue is cancelled: the next touch of the page ends the print view.
    var release = function () { document.removeEventListener('pointerdown', release, true); document.removeEventListener('keydown', release, true); window.removeEventListener('focus', release); endPrint(); };
    setTimeout(function () {
      if (!S.printing) return;
      if (document.addEventListener) { document.addEventListener('pointerdown', release, true); document.addEventListener('keydown', release, true); }
      window.addEventListener('focus', release);
    }, 1000);
  });
  window.addEventListener('beforeprint', beginPrint);
  window.addEventListener('afterprint', endPrint);
  window.addEventListener('resize', measureSoon);
  if (window.ResizeObserver) { var ro = new ResizeObserver(measureSoon); ro.observe(ROOT); ro.observe(MAIN); }

  // Narrow layout is decided before the first paint so the nav does not jump.
  ROOT.classList.toggle('ax-narrow', ROOT.getBoundingClientRect().width < 760);
  S.narrow = ROOT.classList.contains('ax-narrow');
  try { renderAll(false); } catch (e) { startFailed(e); return; }
  var loadingNote = document.getElementById('ax-loading');
  if (loadingNote) loadingNote.hidden = true;
})();
