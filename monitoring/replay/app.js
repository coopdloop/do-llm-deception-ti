'use strict';
// Everything in a visit was written by an attacker. It is only ever added as plain text, never as HTML.
const $ = id => document.getElementById(id);
const DECOY = { ssh: 'SSH', telnet: 'Telnet', web: 'Web', mysql: 'MySQL', ai: 'AI tools' };
const PAGE = 200;
const calm = matchMedia('(prefers-reduced-motion: reduce)');

function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  el.append(...kids.flat(Infinity).filter(x => x !== null && x !== undefined && x !== false));
  return el;
}
const many = (n, word) => `${n.toLocaleString()} ${word}${n === 1 ? '' : 's'}`;
function elapsed(s) {
  s = Math.round(s);
  const two = n => String(n).padStart(2, '0');
  return s >= 3600 ? `${Math.floor(s / 3600)}:${two(Math.floor(s / 60) % 60)}:${two(s % 60)}` : `${Math.floor(s / 60)}:${two(s % 60)}`;
}
function duration(s) {
  if (s < 1) return 'under 1 second';
  if (s < 60) return many(s, 'second');
  if (s < 3600) return `${Math.floor(s / 60)} min ${s % 60} s`;
  return `${Math.floor(s / 3600)} h ${Math.floor(s / 60) % 60} min`;
}
const clock = t => new Date(t * 1000).toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit', second: '2-digit' });
const shortClock = t => new Date(t * 1000).toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
const badge = d => h('span', { class: `badge ${d}` }, DECOY[d]);
// How automated a visit looked, as a colored tag
const tone = label => /scripted/i.test(label) ? 'bot' : label === 'Adapting' ? 'adapt' : 'unclear';
const pill = label => h('span', { class: `pill ${tone(label)}` }, label);
// Small line icons, drawn in a 16×16 box
const ICON = {
  play: 'M5 3.2v9.6L13 8z', pause: 'M4.5 3h2.6v10H4.5zM8.9 3h2.6v10H8.9z',
  prev: 'M10 3.5 5.5 8l4.5 4.5', next: 'M6 3.5 10.5 8 6 12.5', chevron: 'M4 6.5 8 10.5l4-4',
  copy: 'M5.5 5.5h7v7h-7zM3.5 10.5v-7h7', out: 'M9 3h4v4M13 3 7.5 8.5M11 9.5V13H3V5h3.5', filter: 'M2.5 3.5h11L9 9v4l-2 1V9z',
  lock: 'M4.5 7.5h7v6h-7zM6 7.5v-2a2 2 0 0 1 4 0v2', prompt: 'M3 4.5 6.5 8 3 11.5M8.5 12h4.5',
  globe: 'M8 2.5a5.5 5.5 0 1 0 0 11 5.5 5.5 0 1 0 0-11zM2.5 8h11M8 2.5c-2.2 2.4-2.2 8.6 0 11M8 2.5c2.2 2.4 2.2 8.6 0 11',
  spark: 'M8 2.5 9.3 6.7 13.5 8 9.3 9.3 8 13.5 6.7 9.3 2.5 8 6.7 6.7z', close: 'M4.5 4.5l7 7M11.5 4.5l-7 7',
  db: 'M3.5 4.5c0-1.1 2-2 4.5-2s4.5.9 4.5 2-2 2-4.5 2-4.5-.9-4.5-2zM3.5 4.5v7c0 1.1 2 2 4.5 2s4.5-.9 4.5-2v-7M3.5 8c0 1.1 2 2 4.5 2s4.5-.9 4.5-2',
};
function icon(name) {
  const ns = 'http://www.w3.org/2000/svg', svg = document.createElementNS(ns, 'svg'), path = document.createElementNS(ns, 'path');
  svg.setAttribute('viewBox', '0 0 16 16'); svg.setAttribute('aria-hidden', 'true'); svg.setAttribute('class', 'icon');
  path.setAttribute('d', ICON[name]);
  if (!['play', 'pause'].includes(name)) path.setAttribute('class', 'line');
  svg.append(path);
  return svg;
}
const save = (k, v) => { try { localStorage.setItem(k, v); } catch { /* private window */ } };
const load = k => { try { return localStorage.getItem(k); } catch { return null; } };

// ---- list of visits ----
let visits = [], shown = PAGE, openId = null, asked = 0;
const off = new Set(JSON.parse(load('off') || '[]'));
$('hide').value = load('hide') || '';
$('acted').checked = load('acted') !== 'no';
$('group').checked = load('group') !== 'no';

for (const d of Object.keys(DECOY)) {
  const b = h('button', { class: d, type: 'button', 'aria-pressed': String(!off.has(d)) }, DECOY[d]);
  b.onclick = () => {
    off.has(d) ? off.delete(d) : off.add(d);
    b.setAttribute('aria-pressed', String(!off.has(d)));
    save('off', JSON.stringify([...off]));
    reset();
  };
  $('decoys').append(b);
}
for (const id of ['search', 'hide']) $(id).oninput = () => { if (id === 'hide') save('hide', $('hide').value.trim()); reset(); };
for (const id of ['acted', 'group']) $(id).onchange = () => { save(id, $(id).checked ? 'yes' : 'no'); reset(); };
function reset() { shown = PAGE; drawList(); }

// A complete address matches only itself, so 1.2.3.4 does not also find 11.2.3.45
const wholeIp = w => /^\d{1,3}(\.\d{1,3}){3}$/.test(w) || /^[0-9a-f]*:[0-9a-f:]*:[0-9a-f]*$/.test(w);
function chosen() {
  const words = $('search').value.toLowerCase().split(/\s+/).filter(Boolean), hide = $('hide').value.trim();
  const rows = visits.filter(v => v.ip !== hide && v.decoys.some(d => !off.has(d)) &&
    (!$('acted').checked || v.commands || v.requests || v.data || v.tools) &&
    (!words.length || words.every(w => wholeIp(w) ? v.ip.toLowerCase() === w : [v.ip, v.country, v.network, v.headline, v.verdict.label, ...v.ai].join(' ').toLowerCase().includes(w))));
  if (!$('group').checked) return rows.map(v => ({ v, n: 1 }));
  const groups = new Map();
  for (const v of rows) {
    const g = groups.get(v.sameAs);
    if (g) g.n++; else groups.set(v.sameAs, { v, n: 1 });
  }
  return [...groups.values()];
}

function size(v) {
  const parts = [];
  if (v.logins) parts.push(many(v.logins, 'login'));
  if (v.commands) parts.push(many(v.commands, 'command'));
  if (v.requests) parts.push(many(v.requests, 'web request'));
  if (v.data) parts.push(many(v.data, 'MySQL message'));
  if (v.tools) parts.push(many(v.tools, 'AI request'));
  return parts.join(', ');
}

// A country's flag, from its two-letter code
const flag = cc => /^[A-Z]{2}$/.test(cc || '') ? String.fromCodePoint(...[...cc].map(c => 0x1F1E6 + c.charCodeAt(0) - 65)) : '';
const dayOf = t => new Date(t * 1000).toDateString();
function dayName(t) {
  const d = new Date(t * 1000), today = new Date(), yesterday = new Date(today - 864e5);
  if (d.toDateString() === today.toDateString()) return 'Today';
  if (d.toDateString() === yesterday.toDateString()) return 'Yesterday';
  return d.toLocaleDateString([], { weekday: 'short', month: 'short', day: 'numeric', year: d.getFullYear() === today.getFullYear() ? undefined : 'numeric' });
}
// Recent visits say how long ago; older ones give the time, under a heading for their day
function when(v) {
  if (v.live) return h('span', { class: 'live' }, 'Active');
  const ago = Date.now() / 1000 - v.start;
  const text = ago < 60 ? 'just now' : ago < 3600 ? `${Math.floor(ago / 60)} min ago`
    : new Date(v.start * 1000).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
  return h('time', { datetime: new Date(v.start * 1000).toISOString(), title: clock(v.start) }, text);
}

function drawList() {
  const rows = chosen(), at = $('list').scrollTop, focused = document.activeElement?.dataset?.id;
  $('count').textContent = $('group').checked ? many(rows.length, 'pattern') : many(rows.length, 'visit');
  const items = [];
  let day = null;
  for (const { v, n } of rows.slice(0, shown)) {
    if (dayOf(v.start) !== day) { day = dayOf(v.start); items.push(h('li', { class: 'day' }, dayName(v.start))); }
    items.push(h('li', {},
      h('button', { type: 'button', 'data-id': v.id, 'aria-current': String(v.id === openId), onclick: () => { location.hash = v.id; } },
        h('span', { class: 'strip', 'aria-hidden': 'true' }, v.decoys.map(d => h('span', { class: d }))),
        h('div', { class: 'row' }, h('b', {}, v.headline), when(v)),
        h('div', { class: 'who' }, flag(v.cc) && h('span', { class: 'cc', 'aria-hidden': 'true' }, flag(v.cc)), [v.ip, v.country, v.network].filter(Boolean).join(' · ')),
        h('div', { class: 'marks' }, v.decoys.map(badge), h('span', {}, duration(v.seconds)), pill(v.verdict.label),
          n > 1 && h('span', {}, `${n} alike`), v.ai.length ? h('span', { class: 'flag ai' }, 'AI signal') : null))));
  }
  $('list').replaceChildren(...items,
    ...(rows.length > shown ? [h('li', {}, h('button', { type: 'button', class: 'more', onclick: () => { shown += PAGE; drawList(); } }, 'Show more'))] : []),
    ...(rows.length ? [] : [h('li', { class: 'empty' }, 'No visits match these filters.')]));
  $('list').scrollTop = at;
  if (focused) $('list').querySelector(`[data-id="${CSS.escape(focused)}"]`)?.focus({ preventScroll: true });
}

async function refresh() {
  try {
    const r = await fetch('/api/visits');
    if (!r.ok) throw Error();
    visits = (await r.json()).visits;
    $('lost').hidden = true;
    drawList();
    return true;
  } catch {
    $('lost').hidden = false;
    return false;
  }
}
$('retry').onclick = refresh;

// ---- one visit ----
let visit = null, now = 0, playing = false, timer = 0, typist = 0, speed = 1;

const REPLY = { log: 'Server replied', settings: 'Server replied (looked up from the decoy’s current settings)' };
// A small picture of the decoy's page. The frame may not run scripts, send forms or load anything.
function preview(s) {
  const cut = (s.reply || '').indexOf('\n\n');
  if (s.type !== 'request' || cut < 0 || !/^content-type:\s*text\/html/im.test(s.reply.slice(0, cut))) return [];
  const box = h('div', { class: 'page' }, h('iframe', { sandbox: '', srcdoc: s.reply.slice(cut + 2), loading: 'lazy', tabindex: -1, title: 'The page as a browser would show it' }));
  const button = h('button', { type: 'button', class: 'link', 'aria-expanded': 'false', onclick: () => {
    const big = box.classList.toggle('big');
    button.textContent = big ? 'Make smaller' : 'Make larger'; button.setAttribute('aria-expanded', String(big));
  } }, 'Make larger');
  return [h('div', { class: 'label after' }, 'As a browser would show it', button), box];
}

// Long text shows its first lines, with a button for the rest
const FOLD = 15;
function folded(text, cls) {
  const lines = text.split('\n'), short = lines.slice(0, FOLD).join('\n');
  if (lines.length <= FOLD + 3) return h('pre', { class: cls, tabindex: text.length > 900 ? 0 : null }, text);
  const pre = h('pre', { class: cls }, short), rest = `Show ${(lines.length - FOLD).toLocaleString()} more lines`;
  const more = h('button', { type: 'button', class: 'link unfold after', 'aria-expanded': 'false', onclick: () => {
    const open = more.getAttribute('aria-expanded') !== 'true';
    pre.textContent = open ? text : short; pre.classList.toggle('open', open); pre.tabIndex = open ? 0 : -1;
    more.setAttribute('aria-expanded', String(open)); more.textContent = open ? 'Show fewer lines' : rest;
  } }, rest);
  return [pre, more];
}

// A web request or reply: the first line stands out, the headers fold away, the body stays
function httpParts(text) {
  const cut = text.indexOf('\n\n'), [first, ...headers] = (cut < 0 ? text : text.slice(0, cut)).split('\n');
  return { first, headers, body: cut < 0 ? '' : text.slice(cut + 2) };
}
function headerList(headers) {
  if (!headers.length) return null;
  const agent = headers.find(x => /^user-agent:/i.test(x));
  return h('details', { class: 'headers' },
    h('summary', {}, many(headers.length, 'header'), agent ? h('span', {}, agent.replace(/^user-agent:\s*/i, '')) : null),
    h('pre', {}, headers.join('\n')));
}
const status = code => h('span', { class: `status s${String(code)[0]}` }, String(code));
function request(text) {
  const { first, headers, body } = httpParts(text), m = /^([A-Z]+) (.*)$/.exec(first);
  if (!m) return folded(text, 'sent');
  return [h('div', { class: 'reqline' }, h('span', { class: 'method' }, m[1]), h('span', { class: 'sent path' }, m[2])),
    headerList(headers), body ? folded(body, 'sent body') : null];
}
function response(text) {
  const { first, headers, body } = httpParts(text), m = /^(\d{3})\b\s*(.*)$/.exec(first);
  if (!m) return folded(text, 'reply');
  return [h('div', { class: 'reqline' }, status(m[1]), h('span', { class: 'phrase' }, m[2])), headerList(headers), body ? folded(body, 'reply body') : null];
}

// What the visitor sent, for the copy button
function sentText(s) {
  if (s.type === 'login') return `${s.user}\t${s.password}`;
  if (s.type === 'guesses') return s.guesses.map(([, u, p]) => `${u}\t${p}`).join('\n');
  return s.sent || '';
}
function copyButton(s) {
  const text = sentText(s);
  if (!text.trim()) return null;
  const b = h('button', { type: 'button', class: 'copy', title: 'Copy what the visitor sent', 'aria-label': 'Copy what the visitor sent', onclick: async () => {
    try { await navigator.clipboard.writeText(text); b.dataset.said = 'Copied'; } catch { b.dataset.said = 'Could not copy'; }
    setTimeout(() => { delete b.dataset.said; }, 1500);
  } }, icon('copy'));
  return b;
}

function stepBody(s) {
  const note = (...text) => h('div', { class: 'label after' }, ...text);
  const out = [];
  if (s.type === 'login') {
    out.push(h('pre', {}, h('span', { class: 'prompt' }, `${DECOY[s.decoy]} login: `), h('span', { class: 'sent' }, s.user || '(empty)'),
      '\n', h('span', { class: 'prompt' }, 'password: '), h('span', { class: 'sent' }, s.password || '(empty)')));
    out.push(h('pre', { class: `reply ${s.ok ? 'ok' : s.ok === false ? 'no' : ''}` },
      s.ok === null ? 'Result not known' : s.ok ? (s.used ? 'Let in on purpose' : 'Let in on purpose, then did nothing') : 'Login refused'));
  } else if (s.type === 'guesses') {
    out.push(h('div', { class: 'sent' }, `${s.title} on ${DECOY[s.decoy]} over ${duration(s.until - s.t)}`));
    out.push(note(s.letIn ? `${s.letIn.toLocaleString()} would have been let in; the visitor did not continue` : 'All refused'));
    out.push(h('div', { class: 'guesses', tabindex: 0 }, h('table', {}, s.guesses.map(([t, u, p, ok]) =>
      h('tr', {}, h('td', {}, '+' + elapsed(t - visit.start)), h('td', {}, u || '(empty)'), h('td', {}, p || '(empty)'), h('td', { class: ok ? 'ok' : null }, ok ? 'let in' : ''))))));
    if (s.count > s.guesses.length) out.push(note(`Showing the first ${s.guesses.length}`));
  } else if (s.type === 'end') {
    out.push(h('div', { class: 'label' }, 'The connection closed'));
  } else if (s.type === 'command') {
    out.push(h('pre', {}, h('span', { class: 'prompt' }, s.prompt), h('span', { class: 'sent' }, s.sent)));
    out.push(folded(s.reply || '(no output)', 'reply'));
  } else if (s.type === 'data') {
    if (s.reply) out.push(note('Server greeted the visitor (looked up from the decoy’s current settings)'), folded(s.reply, 'reply'));
    out.push(note(s.sent ? `Visitor sent ${s.what}` : 'Visitor sent nothing'));
    if (s.sent) out.push(folded(s.sent, 'sent'));
  } else {
    out.push(h('div', { class: 'label' }, s.type === 'tool' ? s.title : `Web request to port ${s.port}`));
    out.push(request(s.sent));
    if (s.reply) out.push(note(REPLY[s.from]), s.type === 'request' ? response(s.reply) : folded(s.reply, 'reply'), preview(s));
    else if (s.status) out.push(note('Server replied with status', status(s.status), 'The text was not logged.'));
    else out.push(note('The reply was not logged.'));
  }
  if (s.tell) out.push(h('p', { class: 'giveaway after' }, h('strong', {}, 'Possible giveaway'), s.tell));
  if (s.goal || s.tags.length) out.push(h('div', { class: 'label after' }, s.goal, s.tags.map(t => h('span', { class: `flag${t.startsWith('AI') ? ' ai' : ''}` }, t))));
  return out;
}

const KIND = { login: 'lock', guesses: 'lock', command: 'prompt', request: 'globe', tool: 'spark', data: 'db', end: 'close' };
const hasAI = s => s.tags.some(t => t.startsWith('AI'));

// Where a visitor hung up and connected again
function lastConn(steps, i) {
  while (--i >= 0) if (steps[i].conn) return steps[i].conn;
  return undefined;
}

// ---- the timeline: one line per decoy, which is also the seek control ----
const SEG = 3; // narrowest mark, in pixels
const share = t => Math.max(0, Math.min(1, (t - visit.start) / Math.max(visit.end - visit.start, 1)));
const across = f => `calc((100% - ${SEG}px) * ${f})`;

// The step nearest a point on the timeline (0 to 1). Ties keep the step already shown.
function nearest(f) {
  const t = visit.start + f * Math.max(visit.end - visit.start, 1);
  let best = now, gap = Infinity;
  visit.steps.forEach((s, i) => {
    const d = t < s.t ? s.t - t : t <= (s.until || s.t) ? 0 : t - (s.until || s.t);
    if (d < gap || (d === gap && i === now)) { gap = d; best = i; }
  });
  return best;
}

function hint(n) {
  const s = visit.steps[n], tip = $('tip'), w = tip.parentNode.clientWidth;
  tip.className = s.decoy;
  tip.replaceChildren(h('time', {}, '+' + elapsed(s.t - visit.start)), h('span', {}, s.title));
  tip.hidden = false;
  const x = share(s.t) * (w - SEG) + SEG / 2, half = tip.offsetWidth / 2;
  tip.style.left = `${Math.max(half, Math.min(w - half, x))}px`;
}

function timeline(v) {
  const lanes = Object.keys(DECOY).filter(d => v.steps.some(s => s.decoy === d));
  const place = (el, s) => {
    el.style.left = across(share(s.t));
    if (s.until) el.style.width = across(share(s.until) - share(s.t));
    return el;
  };
  const ai = hasAI;
  const plot = h('div', { class: 'plot' },
    h('div', { class: 'flags' }, v.steps.map(s => [s.tell ? place(h('span', { class: 'mark tell' }), s) : null, ai(s) ? place(h('span', { class: 'mark ai' }), s) : null]).flat()),
    lanes.map(d => h('div', { class: 'track' }, v.steps.filter(s => s.decoy === d).map(s => place(h('span', { class: `seg ${d}`, 'data-n': s.n }), s)))),
    h('div', { id: 'head' }), h('div', { id: 'tip', hidden: true }));
  const pick = e => { const r = plot.getBoundingClientRect(); return nearest((e.clientX - r.left) / r.width); };
  const KEYS = { ArrowRight: 1, ArrowUp: 1, ArrowLeft: -1, ArrowDown: -1, PageUp: 10, PageDown: -10 };
  return h('div', {
    id: 'seek', class: 'timeline', role: 'slider', tabindex: 0, 'aria-label': 'Step', 'aria-valuemin': 1, 'aria-valuemax': v.steps.length,
    onpointerdown: e => {
      if (e.button) return;
      e.preventDefault(); e.currentTarget.setPointerCapture(e.pointerId); e.currentTarget.focus(); go(pick(e));
    },
    onpointermove: e => {
      const n = pick(e); hint(n);
      if (e.currentTarget.hasPointerCapture(e.pointerId) && n !== now) go(n);
    },
    onpointerleave: () => { $('tip').hidden = true; },
    onkeydown: e => {
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const n = e.key === 'Home' ? 0 : e.key === 'End' ? v.steps.length - 1 : KEYS[e.key] === undefined ? null : now + KEYS[e.key];
      if (n === null) return;
      e.preventDefault(); e.stopPropagation(); go(n);
    },
  },
  h('div', { class: 'names', 'aria-hidden': 'true' }, lanes.map(badge)),
  plot,
  h('span'),
  h('div', { class: 'ends', 'aria-hidden': 'true' }, h('span', {}, '0:00'),
    h('span', { class: 'key' }, v.steps.some(s => s.tell) ? h('span', { class: 'tell' }, 'Possible giveaway') : null, v.steps.some(ai) ? h('span', { class: 'ai' }, 'AI signal') : null),
    h('span', {}, elapsed(v.seconds))));
}

function playLabel(on) {
  $('play')?.replaceChildren(icon(on ? 'pause' : 'play'), on ? 'Pause' : 'Play');
}

const jump = (text, steps) => h('button', { class: 'link', type: 'button', onclick: () => go(steps[0]) }, text + (steps.length > 1 ? ` (${steps.length} steps)` : ''));

function drawVisit() {
  const v = visit, row = visits.find(x => x.id === v.id), judged = row?.verdict || { label: v.rhythm.pace, reasons: [] };
  const fact = (k, val) => h('div', { class: 'tile' }, h('dt', {}, k), h('dd', {}, val));
  const card = (cls, title, ...body) => h('div', { class: `card ${cls}` }, h('h3', {}, title), ...body);
  const expanded = load('details') !== 'closed';
  const details = h('div', { id: 'details', class: 'details', hidden: !expanded },
    h('dl', { class: 'tiles' }, fact('Started', clock(v.start)), fact('Ended', row?.live ? 'Still active' : clock(v.end)),
      fact('Elapsed', duration(v.seconds)), fact('Did', size(v)), v.clients.length ? fact('Software', v.clients[0].slice(0, 90)) : null),
    h('div', { class: 'cards' },
      card(tone(judged.label), 'How automated?', h('strong', {}, judged.label), h('ul', {}, judged.reasons.map(r => h('li', {}, r)))),
      v.goals.length ? card('want', 'What it seemed to want (a guess)', h('ul', {}, v.goals.slice(0, 5).map(g => h('li', {}, jump(g.text, g.steps))))) : null,
      v.tells.length ? card('warn', 'Where the decoy may have given itself away', h('ul', {}, v.tells.map(t => h('li', {}, jump(t.text, t.steps))))) : null,
      v.ai.length ? card('ai', 'AI signals', h('ul', {}, v.ai.map(t => h('li', {}, jump(t.replace('AI: ', ''), v.steps.filter(s => s.tags.includes(t)).map(s => s.n)))))) : null));
  const fold = h('button', { type: 'button', class: 'tool fold', 'aria-expanded': String(expanded), 'aria-controls': 'details', onclick: () => {
    details.hidden = !details.hidden;
    fold.setAttribute('aria-expanded', String(!details.hidden));
    save('details', details.hidden ? 'closed' : 'open');
  } }, 'Details', icon('chevron'));
  const copied = h('span', {}, 'Copy IP');
  const copy = async () => {
    try { await navigator.clipboard.writeText(v.ip); copied.textContent = 'Copied'; } catch { copied.textContent = 'Could not copy'; }
    setTimeout(() => { copied.textContent = 'Copy IP'; }, 1500);
  };
  $('main').replaceChildren(
    h('section', { class: 'top' },
      h('div', { class: 'title' },
        h('div', { class: 'name' }, h('h2', {}, v.headline), pill(judged.label), row?.live ? h('span', { class: 'live' }, 'Active now') : null),
        h('div', { class: 'ident' }, flag(row?.cc) && h('span', { class: 'cc', 'aria-hidden': 'true' }, flag(row.cc)), h('span', { class: 'ip' }, v.ip), [v.country, v.network].filter(Boolean).map(t => h('span', {}, t)), v.decoys.map(badge)),
        h('div', { class: 'tools' },
          h('button', { type: 'button', class: 'tool', onclick: copy }, icon('copy'), copied),
          h('button', { type: 'button', class: 'tool', onclick: () => { $('search').value = v.ip; reset(); } }, icon('filter'), 'Only this IP'),
          h('a', { class: 'tool', href: 'https://www.abuseipdb.com/check/' + encodeURIComponent(v.ip), target: '_blank', rel: 'noreferrer noopener' }, 'AbuseIPDB', icon('out')),
          fold)),
      details),
    h('section', { class: 'stage' },
      h('div', { id: 'term', tabindex: 0, 'aria-label': 'What the visitor sent and saw' },
        v.steps.map((s, i) => {
          const fresh = s.conn && s.conn !== lastConn(v.steps, i);
          return h('div', { class: `step ${s.decoy}${fresh ? ' fresh' : ''}`, 'data-n': s.n, 'data-conn': fresh ? `${DECOY[s.decoy]} session ${s.conn}` : null },
            h('time', {}, '+' + elapsed(s.t - v.start)), h('div', {}, stepBody(s)), copyButton(s));
        }),
        v.total > v.steps.length ? h('p', { class: 'label' }, `Showing the first ${v.steps.length} of ${v.total.toLocaleString()} steps.`) : null),
      h('nav', { id: 'steps', 'aria-label': 'Steps' }, v.steps.map(s =>
        h('button', { type: 'button', class: s.decoy, 'data-n': s.n, title: s.title, onclick: () => go(s.n) },
          icon(KIND[s.type] || 'prompt'), h('span', { class: 'what' }, s.title),
          s.tell ? h('span', { class: 'dot tell' }, h('span', { class: 'sr' }, 'possible giveaway')) : null,
          hasAI(s) ? h('span', { class: 'dot ai' }, h('span', { class: 'sr' }, 'AI signal')) : null,
          h('time', {}, '+' + elapsed(s.t - v.start)))))),
    h('section', { class: 'player', 'aria-label': 'Replay controls' },
      h('div', { class: 'transport' },
        h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Previous step', onclick: () => go(now - 1) }, icon('prev')),
        h('button', { id: 'play', type: 'button', onclick: toggle }),
        h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Next step', onclick: () => go(now + 1) }, icon('next'))),
      timeline(v),
      h('div', { class: 'readout' },
        h('span', { id: 'clock' }),
        h('div', { class: 'speed', role: 'group', 'aria-label': 'Speed' },
          [[0.5, '½×', 'Half speed'], [1, '1×', 'Normal speed'], [2, '2×', '2× speed'], [5, '5×', '5× speed']].map(([n, t, name]) =>
            h('button', { type: 'button', 'aria-label': name, 'aria-pressed': String(n === speed), onclick: e => {
              speed = n;
              for (const b of e.currentTarget.parentNode.children) b.setAttribute('aria-pressed', String(b === e.currentTarget));
            } }, t))))));
  playLabel(false);
  mark(0, false);
}

function mark(n, follow = true) {
  now = Math.max(0, Math.min(n, visit.steps.length - 1));
  for (const el of $('term').querySelectorAll('.step')) {
    el.classList.toggle('now', +el.dataset.n === now);
    el.classList.toggle('later', playing && +el.dataset.n > now);
    if (+el.dataset.n !== now) el.classList.remove('typing');
  }
  for (const el of $('steps').children) el.setAttribute('aria-current', String(+el.dataset.n === now));
  for (const el of $('seek').querySelectorAll('.seg')) el.classList.toggle('on', +el.dataset.n === now);
  const s = visit.steps[now], at = '+' + elapsed(s.t - visit.start);
  $('head').style.left = `calc(${across(share(s.t))} + ${SEG / 2 - 1}px)`;
  $('seek').setAttribute('aria-valuenow', now + 1);
  $('seek').setAttribute('aria-valuetext', `Step ${now + 1} of ${visit.steps.length}, ${at}, ${s.title}`);
  $('clock').replaceChildren(h('b', {}, `Step ${now + 1}`), ` of ${visit.steps.length} · ${at}`);
  if (follow) {
    $('term').querySelector(`[data-n="${now}"]`)?.scrollIntoView({ block: 'nearest' });
    $('steps').querySelector(`[data-n="${now}"]`)?.scrollIntoView({ block: 'nearest' });
  }
}
function go(n) { stop(); mark(n); }
function stop() {
  playing = false; clearTimeout(timer); clearInterval(typist);
  $('term')?.classList.remove('playing');
  document.querySelectorAll('.typing').forEach(el => finishTyping(el));
  document.querySelectorAll('.later').forEach(el => el.classList.remove('later'));
  playLabel(false);
}
function finishTyping(el) {
  const sent = el.querySelector('.sent');
  if (sent && sent.dataset.full !== undefined) { sent.textContent = sent.dataset.full; delete sent.dataset.full; }
  el.classList.remove('typing');
}
function type(el, done) {
  const sent = el.querySelector('.sent'), text = sent?.textContent || '';
  if (!sent || calm.matches || visit.steps[now].type !== 'command') return done();
  sent.dataset.full = text; sent.textContent = ''; el.classList.add('typing');
  const ticks = Math.max(1, Math.min(24, text.length) / speed); let i = 0;
  typist = setInterval(() => {
    sent.textContent = text.slice(0, Math.ceil(text.length * ++i / ticks));
    if (i >= ticks) { clearInterval(typist); finishTyping(el); el.scrollIntoView({ block: 'nearest' }); done(); }
  }, 25);
}
function playFrom(n) {
  mark(n);
  type($('term').querySelector(`[data-n="${now}"]`), () => {
    if (!playing) return;
    if (now >= visit.steps.length - 1) return stop();
    // Keep a hint of the real pauses, but never make anyone wait for them
    const gap = visit.steps[now + 1].t - visit.steps[now].t;
    timer = setTimeout(() => playFrom(now + 1), Math.max(600, Math.min(2500, gap * 1000)) / speed);
  });
}
function toggle() {
  if (playing) return stop();
  const from = now >= visit.steps.length - 1 ? 0 : now;
  stop(); playing = true;
  $('term').classList.add('playing'); playLabel(true);
  playFrom(from);
}
document.addEventListener('keydown', e => {
  if (!visit || e.metaKey || e.ctrlKey || e.altKey || e.target.closest('input,select,button,a,summary')) return;
  if (e.key === ' ') { e.preventDefault(); toggle(); }
  if (e.key === 'ArrowRight') { e.preventDefault(); go(now + 1); }
  if (e.key === 'ArrowLeft') { e.preventDefault(); go(now - 1); }
});

async function open(id) {
  const mine = ++asked;
  if (visit) stop();
  openId = id; drawList();
  try {
    const r = await fetch('/api/visits/' + encodeURIComponent(id));
    if (mine !== asked) return;
    if (!r.ok) { visit = null; return $('main').replaceChildren(h('p', { class: 'empty' }, 'This visit is no longer in the log. Pick another from the list.')); }
    const found = await r.json();
    if (mine !== asked) return;
    visit = found; drawVisit();
  } catch {
    if (mine === asked) { visit = null; $('main').replaceChildren(h('p', { class: 'empty' }, 'Could not load this visit. Check that the tunnel is still open.')); }
  }
}
function route() {
  const id = location.hash.slice(1);
  if (id) return open(id);
  const first = chosen()[0];
  if (first) open(first.v.id);
  else $('main').replaceChildren(h('p', { class: 'empty' }, visits.length ? 'Pick a visit from the list.' : 'No visits recorded yet.'));
}
addEventListener('hashchange', route);
(async () => { await refresh(); route(); setInterval(() => { if (!document.hidden) refresh(); }, 30000); })();
