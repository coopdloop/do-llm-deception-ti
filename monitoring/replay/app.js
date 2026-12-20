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
  el.append(...kids.flat().filter(x => x !== null && x !== undefined && x !== false));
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

function chosen() {
  const words = $('search').value.toLowerCase().split(/\s+/).filter(Boolean), hide = $('hide').value.trim();
  const rows = visits.filter(v => v.ip !== hide && v.decoys.some(d => !off.has(d)) &&
    (!$('acted').checked || v.commands || v.requests || v.data || v.tools) &&
    (!words.length || words.every(w => [v.ip, v.country, v.network, v.headline, v.verdict.label, ...v.ai].join(' ').toLowerCase().includes(w))));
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

function drawList() {
  const rows = chosen(), at = $('list').scrollTop, focused = document.activeElement?.dataset?.id;
  $('count').textContent = $('group').checked ? many(rows.length, 'pattern') : many(rows.length, 'visit');
  $('list').replaceChildren(...rows.slice(0, shown).map(({ v, n }) => h('li', {},
    h('button', { type: 'button', 'data-id': v.id, 'aria-current': String(v.id === openId), onclick: () => { location.hash = v.id; } },
      h('div', { class: 'row' }, h('b', {}, v.headline), h('span', {}, v.live ? 'now' : shortClock(v.start))),
      h('div', { class: 'who' }, [v.ip, v.country, v.network].filter(Boolean).join(' · ')),
      h('div', { class: 'marks' }, v.decoys.map(badge), h('span', {}, duration(v.seconds)), h('span', {}, v.verdict.label),
        n > 1 && h('span', {}, `${n} alike`), v.ai.length ? h('span', { class: 'flag' }, 'AI signal') : null)))),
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
    drawList();
    return true;
  } catch {
    $('count').textContent = 'Connection lost. Is the tunnel open?';
    return false;
  }
}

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

function stepBody(s) {
  const note = text => h('div', { class: 'label after' }, text);
  const reply = (text, label) => [note(label), h('pre', { class: 'reply', tabindex: text.length > 900 ? 0 : null }, text)];
  const out = [];
  if (s.type === 'login') {
    out.push(h('pre', {}, h('span', { class: 'prompt' }, `${DECOY[s.decoy]} login: `), h('span', { class: 'sent' }, s.user || '(empty)'),
      '\n', h('span', { class: 'prompt' }, 'password: '), h('span', { class: 'sent' }, s.password || '(empty)')));
    out.push(h('pre', { class: 'reply' }, s.ok === null ? 'Result not known' : s.ok ? (s.used ? 'Let in on purpose' : 'Let in on purpose, then did nothing') : 'Login refused'));
  } else if (s.type === 'guesses') {
    out.push(h('div', { class: 'sent' }, `${s.title} on ${DECOY[s.decoy]} over ${duration(s.until - s.t)}`));
    out.push(note(s.letIn ? `${s.letIn.toLocaleString()} would have been let in; the visitor did not continue` : 'All refused'));
    out.push(h('div', { class: 'guesses', tabindex: 0 }, h('table', {}, s.guesses.map(([t, u, p, ok]) =>
      h('tr', {}, h('td', {}, '+' + elapsed(t - visit.start)), h('td', {}, u || '(empty)'), h('td', {}, p || '(empty)'), h('td', {}, ok ? 'let in' : ''))))));
    if (s.count > s.guesses.length) out.push(note(`Showing the first ${s.guesses.length}`));
  } else if (s.type === 'end') {
    out.push(h('div', { class: 'label' }, 'The connection closed'));
  } else if (s.type === 'command') {
    out.push(h('pre', {}, h('span', { class: 'prompt' }, s.prompt), h('span', { class: 'sent' }, s.sent)));
    out.push(h('pre', { class: 'reply', tabindex: s.reply.length > 900 ? 0 : null }, s.reply || '(no output)'));
  } else if (s.type === 'data') {
    if (s.reply) out.push(...reply(s.reply, 'Server greeted the visitor (looked up from the decoy’s current settings)'));
    out.push(note(s.sent ? `Visitor sent ${s.what}` : 'Visitor sent nothing'));
    if (s.sent) out.push(h('pre', { class: 'sent', tabindex: 0 }, s.sent));
  } else {
    out.push(h('div', { class: 'label' }, s.type === 'tool' ? s.title : `Web request to port ${s.port}`));
    out.push(h('pre', { class: 'sent', tabindex: s.sent.length > 900 ? 0 : null }, s.sent));
    if (s.reply) out.push(...reply(s.reply, REPLY[s.from]), ...preview(s));
    else out.push(note(s.status ? `Server replied with status ${s.status}. The text was not logged.` : 'The reply was not logged.'));
  }
  if (s.tell) out.push(h('p', { class: 'tell after' }, 'Possible giveaway: ' + s.tell));
  if (s.goal || s.tags.length) out.push(h('div', { class: 'label after' }, s.goal, s.tags.map(t => h('span', { class: 'flag' }, t))));
  return out;
}

// Where a visitor hung up and connected again
function lastConn(steps, i) {
  while (--i >= 0) if (steps[i].conn) return steps[i].conn;
  return undefined;
}

function beat(v) {
  const span = Math.max(v.end - v.start, 1), ns = 'http://www.w3.org/2000/svg', W = 1000;
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', `0 0 ${W} 26`); svg.setAttribute('preserveAspectRatio', 'none'); svg.setAttribute('aria-hidden', 'true');
  const bar = (x, y, w, hgt, cls) => {
    const r = document.createElementNS(ns, 'rect');
    for (const [k, val] of Object.entries({ x, y, width: w, height: hgt, class: cls })) r.setAttribute(k, val);
    svg.append(r); return r;
  };
  bar(0, 24, W, 1, 'axis');
  v.steps.forEach(s => {
    const x = (s.t - v.start) / span * (W - 4), w = s.until ? Math.max(4, (s.until - s.t) / span * (W - 4)) : 3;
    const r = bar(x, 4, w, 19, s.decoy); r.dataset.n = s.n;
    const tip = document.createElementNS(ns, 'title'); tip.textContent = `+${elapsed(s.t - v.start)}  ${s.title}`; r.append(tip);
    r.onclick = () => go(s.n);
  });
  return svg;
}

const jump = (text, steps) => h('button', { class: 'link', type: 'button', onclick: () => go(steps[0]) }, text + (steps.length > 1 ? ` (${steps.length} steps)` : ''));

function drawVisit() {
  const v = visit, row = visits.find(x => x.id === v.id), judged = row?.verdict || { label: v.rhythm.pace, reasons: [] };
  const fact = (k, val) => h('div', {}, h('dt', {}, k), h('dd', {}, val));
  const last = v.steps.length - 1;
  $('main').replaceChildren(
    h('section', { class: 'top' },
      h('div', { class: 'title' }, h('h2', {}, v.headline), h('span', {}, [v.ip, v.country, v.network].filter(Boolean).join(' · ')), v.decoys.map(badge)),
      h('dl', { class: 'facts' }, fact('Started', clock(v.start)), fact('Ended', row?.live ? 'Still active' : clock(v.end)),
        fact('Elapsed', duration(v.seconds)), fact('Did', size(v)), v.clients.length ? fact('Software', v.clients[0].slice(0, 90)) : null),
      h('div', { class: 'why' },
        h('div', {}, h('h3', {}, 'How automated?'), h('strong', {}, judged.label), h('ul', {}, judged.reasons.map(r => h('li', {}, r)))),
        v.goals.length ? h('div', {}, h('h3', {}, 'What it seemed to want (a guess)'), h('ul', {}, v.goals.slice(0, 5).map(g => h('li', {}, jump(g.text, g.steps))))) : null,
        v.tells.length ? h('div', {}, h('h3', {}, 'Where the decoy may have given itself away'), h('ul', {}, v.tells.map(t => h('li', {}, jump(t.text, t.steps))))) : null,
        v.ai.length ? h('div', {}, h('h3', {}, 'AI signals'), h('ul', {}, v.ai.map(t => h('li', {}, jump(t.replace('AI: ', ''), v.steps.filter(s => s.tags.includes(t)).map(s => s.n)))))) : null),
      h('div', { class: 'beat' }, beat(v), h('div', { class: 'ends' }, h('span', {}, '0:00'), h('span', {}, 'When each step happened'), h('span', {}, elapsed(v.seconds))))),
    h('section', { class: 'stage' },
      h('div', { id: 'term', tabindex: 0, 'aria-label': 'What the visitor sent and saw' },
        v.steps.map((s, i) => h('div', { class: `step ${s.decoy}${s.conn && i && s.conn !== lastConn(v.steps, i) ? ' fresh' : ''}`, 'data-n': s.n }, h('time', {}, '+' + elapsed(s.t - v.start)), h('div', {}, stepBody(s)))),
        v.total > v.steps.length ? h('p', { class: 'label' }, `Showing the first ${v.steps.length} of ${v.total.toLocaleString()} steps.`) : null),
      h('nav', { id: 'steps', 'aria-label': 'Steps' }, v.steps.map(s =>
        h('button', { type: 'button', class: s.decoy, 'data-n': s.n, title: s.title, onclick: () => go(s.n) }, h('span', {}, s.title), h('time', {}, '+' + elapsed(s.t - v.start)))))),
    h('section', { class: 'player', 'aria-label': 'Replay controls' },
      h('button', { id: 'play', type: 'button', onclick: toggle }, 'Play'),
      h('button', { type: 'button', 'aria-label': 'Previous step', onclick: () => go(now - 1) }, '‹'),
      h('button', { type: 'button', 'aria-label': 'Next step', onclick: () => go(now + 1) }, '›'),
      h('input', { id: 'seek', type: 'range', min: 0, max: last, 'aria-label': 'Step', oninput: e => go(+e.target.value) }),
      h('span', { id: 'clock' }),
      h('select', { 'aria-label': 'Speed', onchange: e => { speed = +e.target.value; } },
        [[0.5, 'Half speed'], [1, 'Normal speed'], [2, '2× speed'], [5, '5× speed']].map(([n, t]) => h('option', { value: n, selected: n === speed }, t)))));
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
  for (const el of document.querySelectorAll('.beat rect[data-n]')) el.classList.toggle('on', +el.dataset.n === now);
  $('seek').value = now;
  $('clock').textContent = `Step ${now + 1} of ${visit.steps.length} · +${elapsed(visit.steps[now].t - visit.start)}`;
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
  if ($('play')) $('play').textContent = 'Play';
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
  $('term').classList.add('playing'); $('play').textContent = 'Pause';
  playFrom(from);
}
document.addEventListener('keydown', e => {
  if (!visit || e.metaKey || e.ctrlKey || e.altKey || e.target.closest('input,select,button,a')) return;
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
