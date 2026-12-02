// In-browser replay of the VaultShare flow. Keys, UUIDs and ciphertext are random
// stand-ins; the behaviour follows client/ and client/threat_model_test.go.
const $ = (s) => document.querySelector(s);
const $$ = (s) => [...document.querySelectorAll(s)];
const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
const wait = (ms) => new Promise((r) => setTimeout(r, reduceMotion ? 0 : ms));
const hex = (n) => [...crypto.getRandomValues(new Uint8Array(n))].map((b) => b.toString(16).padStart(2, '0')).join('');
const cap = (s) => s[0].toUpperCase() + s.slice(1);

const USERS = ['alice', 'bob', 'charlie', 'david'];
const CHUNKS = [
  ['Security review notes', '- Encrypt every chunk', '- Verify integrity before decrypting'],
  ['- Rotate keys after revocation'],
];
const NEXT = ['Store a file as Alice', 'Share it: Alice → Bob → Charlie, Alice → David', 'Revoke Bob', 'Now try the attacks →'];

let S;
function fresh() {
  return {step: 0, busy: false, objects: [], access: {}, revoked: new Set(), keyGen: 1,
          chunkKeys: [], swapped: false, usedInvite: null, t0: performance.now(), logN: 0};
}

/* ---------- storage table ---------- */
function addObj(kind, label, opts = {}) {
  const obj = {key: hex(4), kind, label, bytes: hex(opts.len || 14), state: 'fresh', ...opts};
  S.objects.push(obj);
  return obj;
}
function find(kind, label) { return S.objects.find((o) => o.kind === kind && o.label === label && o.state !== 'gone'); }
function renderStore() {
  const live = S.objects.filter((o) => o.state !== 'removed');
  $('#store').replaceChildren(...live.map((o) => {
    const tr = document.createElement('tr');
    tr.className = o.state;
    tr.innerHTML = `<td class="mono k">${o.key}…</td><td><span class="kind ${o.kind}">${o.kind}</span> ${o.label}</td><td class="mono b">${o.bytes}…</td>`;
    return tr;
  }));
  if (!live.length) $('#store').innerHTML = '<tr class="none"><td colspan="3">Empty. Nothing stored yet.</td></tr>';
  $('#obj-count').textContent = `${live.filter((o) => o.state !== 'gone').length} objects`;
  setTimeout(() => S.objects.forEach((o) => { if (o.state === 'fresh' || o.state === 'touched') o.state = ''; }), 0);
}
function touch(obj) { obj.bytes = hex(14); obj.state = 'touched'; }

/* ---------- log ---------- */
function log(actor, text, result = '', cls = 'ok') {
  const li = document.createElement('li');
  const t = ((performance.now() - S.t0) / 1000).toFixed(2).padStart(6, ' ');
  li.innerHTML = `<span class="t">+${t}s</span><span class="a a-${actor}">${actor}</span><span class="x"></span><span class="r ${cls}"></span>`;
  li.querySelector('.x').textContent = text;
  li.querySelector('.r').textContent = result;
  $('#log').prepend(li);
  S.logN += 1;
  $('#log-count').textContent = `${S.logN}`;
}

/* ---------- tree ---------- */
function renderTree() {
  USERS.slice(1).forEach((u) => {
    const node = $(`.who[data-u="${u}"]`);
    const has = S.access[u];
    const rev = S.revoked.has(u);
    node.classList.toggle('on', Boolean(has));
    node.classList.toggle('revoked', rev);
    node.querySelector(':scope > small').textContent = rev ? 'revoked' : has ? `via ${has}` : '';
  });
  $('.who[data-u="alice"]').classList.toggle('on', Boolean(S.access.alice));
  const n = Object.values(S.access).filter(Boolean).length;
  $('#tree-note').textContent = !n ? 'Nobody has the file yet.'
    : S.revoked.size ? `${n} people can open it. Revoking Bob also cut off Charlie, who got the file through him. David keeps access.`
    : n === 1 ? 'Only Alice can open it.' : `${n} people can open it.`;
}

/* ---------- steps ---------- */
async function stepStore() {
  for (const u of USERS) {
    addObj('user', u, {len: 14});
    log(u, 'POST /api/users/init → token issued', '200');
  }
  renderStore();
  await wait(350);
  const meta = addObj('meta', 'project-notes.txt');
  S.chunkKeys = [addObj('chunk', 'c1')];
  addObj('ref', 'alice → file');
  S.access.alice = 'owner';
  log('alice', 'POST /api/files/store project-notes.txt', '200');
  renderStore(); renderTree();
  await wait(350);
  S.chunkKeys.push(addObj('chunk', 'c2'));
  touch(meta);
  log('alice', 'POST /api/files/append · lock file, version 1 → 2', '200');
  renderStore();
}

async function share(from, to) {
  const inv = addObj('invite', `${from} → ${to}`, {len: 14});
  log(from, `POST /api/share/invite → ${to} (RSA-encrypted for ${to})`, '200');
  renderStore();
  await wait(320);
  inv.state = 'gone';
  addObj('ref', `${to} → file`);
  S.access[to] = from;
  if (from === 'bob' && to === 'charlie') S.usedInvite = inv.key;
  log(to, 'POST /api/share/accept · invitation deleted after use', '200');
  renderStore(); renderTree();
  await wait(320);
  inv.state = 'removed';
}

async function stepShare() {
  await share('alice', 'bob');
  await share('alice', 'david');
  await share('bob', 'charlie');
  renderStore();
}

async function stepRevoke() {
  log('alice', 'POST /api/share/revoke bob', '200');
  await wait(250);
  for (const u of ['bob', 'charlie']) {
    $(`.who[data-u="${u}"]`).classList.add('bfs');
    await wait(260);
  }
  log('server', 'BFS from bob → {bob, charlie}', '2 found', 'info');
  await wait(300);
  const old = S.objects.filter((o) => ['meta', 'chunk'].includes(o.kind) && o.state !== 'gone');
  old.forEach((o) => { o.state = 'gone'; });
  ['bob', 'charlie'].forEach((u) => { find('ref', `${u} → file`).state = 'gone'; S.access[u] = null; S.revoked.add(u); });
  S.keyGen = 2;
  log('server', 'new fileEncKey, fileHMACKey and metadata keys', 'gen 2', 'info');
  addObj('meta', 'project-notes.txt');
  S.chunkKeys = [addObj('chunk', 'c1'), addObj('chunk', 'c2')];
  ['alice', 'david'].forEach((u) => touch(find('ref', `${u} → file`)));
  log('server', 're-encrypt 2 chunks under new storage keys; re-point alice, david', 'done', 'info');
  $$('.who.bfs').forEach((n) => n.classList.remove('bfs'));
  renderStore(); renderTree();
  await wait(700);
  old.forEach((o) => { o.state = 'removed'; });
  S.objects.filter((o) => o.kind === 'ref' && o.state === 'gone').forEach((o) => { o.state = 'removed'; });
  log('server', 'delete old metadata, old chunks and 2 file references', '5 deleted', 'info');
  renderStore();
}

/* ---------- loading ---------- */
function showResult(html) { $('#result').innerHTML = html; }
function loadAs(u) {
  if (!S.access.alice) { showResult('<p class="muted">There is no file yet. Store it first.</p>'); return; }
  if (!S.access[u]) {
    log(u, 'GET /api/files/load project-notes.txt', 'denied', 'bad');
    const why = S.revoked.has(u)
      ? `${cap(u)}’s file reference was deleted when Alice revoked ${u === 'bob' ? 'him' : 'Bob, because Charlie got the file through Bob'}.`
      : `Nobody has shared the file with ${cap(u)} yet.`;
    showResult(`<p class="status bad">Denied · ${cap(u)} has no reference to this file</p><p>${why}</p>`);
    return;
  }
  if (S.swapped) {
    log(u, 'GET /api/files/load project-notes.txt', 'integrity error', 'bad');
    showResult(`<p class="status bad">Integrity error · HMAC mismatch on chunk ${S.chunkKeys[0].key}…</p>
      <p>The bytes at that key are a valid chunk, just not the one that belongs there. Each chunk’s HMAC covers its own storage key, so the swap is caught before anything is decrypted.</p>
      <p class="test">TestChunkSwapAttack</p>`);
    return;
  }
  log(u, 'GET /api/files/load project-notes.txt', `${CHUNKS.length} chunks ok`);
  const lines = CHUNKS.flatMap((c, i) => c.map((line, j) => `<div class="line"><span class="ln">${j === 0 ? `c${i + 1}` : ''}</span><span>${line.replace(/</g, '&lt;')}</span></div>`)).join('');
  showResult(`<p class="status ok">Opened as ${cap(u)} · HMAC checked on each chunk · keys gen ${S.keyGen}</p><div class="file">${lines}</div>`);
}

/* ---------- attacks ---------- */
async function attack(kind) {
  if (kind === 'swap' && !S.swapped) {
    const [a, b] = S.chunkKeys;
    [a.bytes, b.bytes] = [b.bytes, a.bytes];
    a.state = b.state = 'bad';
    S.swapped = true;
    log('attacker', `swap the bytes stored at ${a.key}… and ${b.key}…`, 'tampered', 'bad');
    renderStore();
    $('[data-attack="undo"]').hidden = false;
    $('[data-attack="swap"]').disabled = true;
    await wait(250);
    loadAs('alice');
  } else if (kind === 'undo' && S.swapped) {
    const [a, b] = S.chunkKeys;
    [a.bytes, b.bytes] = [b.bytes, a.bytes];
    a.state = b.state = '';
    S.swapped = false;
    log('attacker', 'put the chunks back', 'restored', 'info');
    renderStore();
    $('[data-attack="undo"]').hidden = true;
    $('[data-attack="swap"]').disabled = false;
    loadAs('alice');
  } else if (kind === 'oldkey') {
    log('bob', `decrypt chunk ${S.chunkKeys[0].key}… with his gen-1 file keys`, 'HMAC mismatch', 'bad');
    showResult(`<p class="status bad">Bob’s old keys don’t work · HMAC mismatch</p>
      <p>Bob saved the gen-1 file keys before he was revoked. Revocation generated new keys and re-encrypted every chunk, so the old keys can’t verify or decrypt anything stored now.</p>
      <p class="test">TestRevokedUserOldKeysFailOnNewChunks</p>`);
  } else if (kind === 'replay') {
    log('bob', `POST /api/share/accept ${S.usedInvite || hex(4)}… (Charlie’s used invitation)`, 'missing or revoked', 'bad');
    showResult(`<p class="status bad">Replay rejected · invitation missing or revoked</p>
      <p>An invitation is deleted from storage once it’s accepted, or when the sender revokes it. There’s nothing left to replay.</p>
      <p class="test">TestReplayInvitation</p>`);
  }
}

/* ---------- controls ---------- */
function renderControls() {
  $$('#stepper li').forEach((li, i) => {
    li.classList.toggle('done', i < S.step);
    li.classList.toggle('now', i === S.step);
  });
  const next = $('#next');
  next.textContent = NEXT[S.step];
  next.disabled = S.busy;
  $('#attack-box').hidden = S.step < 3;
}

async function runNext() {
  if (S.busy) return;
  if (S.step === 3) { $('#attack-box').scrollIntoView({behavior: reduceMotion ? 'auto' : 'smooth', block: 'nearest'}); $('[data-attack="swap"]').focus(); return; }
  S.busy = true; renderControls();
  $('#next').textContent = 'Working…';
  await [stepStore, stepShare, stepRevoke][S.step]();
  S.step += 1;
  S.busy = false;
  renderControls();
}

function reset() {
  S = fresh();
  $('#log').replaceChildren();
  $('#log-count').textContent = '';
  $$('.who').forEach((n) => n.classList.remove('on', 'revoked', 'bfs'));
  $$('[data-attack]').forEach((b) => { b.disabled = false; });
  $('[data-attack="undo"]').hidden = true;
  showResult('<p class="muted">Store the file first, then open it as anyone.</p>');
  renderStore(); renderTree(); renderControls();
}

$('#next').addEventListener('click', runNext);
$('#reset').addEventListener('click', reset);
$('#as').addEventListener('click', (e) => { const b = e.target.closest('[data-load]'); if (b && !S.busy) loadAs(b.dataset.load); });
$('#attack-box').addEventListener('click', (e) => { const b = e.target.closest('[data-attack]'); if (b && !S.busy) attack(b.dataset.attack); });
reset();
