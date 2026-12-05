/* Morten 발치 학습 노트 — encrypted client-side app
 *
 * 영상은 두 가지 방식으로 재생된다.
 *   native : Google 로그인 + 서비스 워커가 드라이브 파일을 Range 스트리밍 →
 *            아이폰/사파리 기본 <video> 플레이어, 자막은 영상 시간에 그대로 물린다.
 *   drive  : 기존 Google Drive /preview iframe + 수동 자막 타이머(폴백).
 */
(() => {
  'use strict';

  // 예기치 않은 스크립트 오류는 화면을 가리지 않고 기록만 남긴다(지원・디버깅용).
  window.addEventListener('error', (e) => {
    try { document.documentElement.dataset.err = (e.message || 'error') + ' @' + (e.lineno || 0); } catch (_) {}
  });

  /* ── 암호 해제 ─────────────────────────────────────────── */
  const MAGIC = 'MRS1';
  const ITER = 250000;

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function fetchBundle() {
    const res = await fetch('data.enc', { cache: 'no-store' });
    if (!res.ok) throw new Error('데이터 파일을 불러오지 못했습니다.');
    const buf = new Uint8Array(await res.arrayBuffer());
    const magic = new TextDecoder().decode(buf.slice(0, 4));
    if (magic !== MAGIC) throw new Error('데이터 형식이 올바르지 않습니다.');
    return { salt: buf.slice(4, 20), iv: buf.slice(20, 32), ct: buf.slice(32) };
  }

  async function decryptWithKey(key, bundle) {
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bundle.iv }, key, bundle.ct);
    return JSON.parse(new TextDecoder().decode(plain));
  }

  // PBKDF2 → AES-GCM 복호화 키. extractable:false 이므로 키 원문은 꺼낼 수 없다.
  async function deriveKey(pw, salt) {
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: ITER, hash: 'SHA-256' },
      base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  }

  async function decryptBundle(pw) {
    const bundle = await fetchBundle();
    const key = await deriveKey(pw, bundle.salt);
    let data;
    try {
      data = await decryptWithKey(key, bundle);
    } catch (e) {
      const err = new Error('비밀번호가 맞지 않습니다.');
      err.code = 'BADPW';
      throw err;
    }
    return { data, key };
  }

  /* ── 해제 키 보관 (IndexedDB) ────────────────────────────
     비밀번호 대신 extractable:false 인 AES-GCM CryptoKey 만 보관한다.
     평문 비밀번호는 어디에도 저장하지 않으며 저장소에는 암호문(data.enc)만 남는다.
     IndexedDB 를 쓸 수 없는 환경(사생활 보호 모드 등)에서는 조용히 실패하고
     예전처럼 매번 비밀번호를 묻는다. */
  const KEYDB = { name: 'morton.keys.v1', version: 1, store: 'keys', id: 'dataKey', syncId: 'syncKey' };

  function idbOpen() {
    return new Promise((resolve, reject) => {
      if (typeof indexedDB === 'undefined' || !indexedDB) { reject(new Error('NO_IDB')); return; }
      let req;
      try { req = indexedDB.open(KEYDB.name, KEYDB.version); } catch (e) { reject(e); return; }
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(KEYDB.store)) db.createObjectStore(KEYDB.store);
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error || new Error('IDB_OPEN'));
      req.onblocked = () => reject(new Error('IDB_BLOCKED'));
    });
  }

  function idbRun(mode, fn) {
    return idbOpen().then((db) => new Promise((resolve, reject) => {
      const close = () => { try { db.close(); } catch (e) {} };
      let tx, out;
      try {
        tx = db.transaction(KEYDB.store, mode);
        out = fn(tx.objectStore(KEYDB.store));
      } catch (e) { close(); reject(e); return; }
      tx.oncomplete = () => { close(); resolve(out && 'result' in out ? out.result : undefined); };
      tx.onerror = () => { close(); reject(tx.error || new Error('IDB_TX')); };
      tx.onabort = () => { close(); reject(tx.error || new Error('IDB_ABORT')); };
    }));
  }

  async function idbPut(id, val) {
    try { await idbRun('readwrite', (s) => s.put(val, id)); return true; } catch (e) { return false; }
  }
  async function idbGet(id) {
    try { const v = await idbRun('readonly', (s) => s.get(id)); return v == null ? null : v; } catch (e) { return null; }
  }
  async function idbDel(id) {
    try { await idbRun('readwrite', (s) => s.delete(id)); return true; } catch (e) { return false; }
  }

  // data.enc 복호화 키 (decrypt 전용)
  const keyStore = (key) => idbPut(KEYDB.id, key);
  const keyLoad = () => idbGet(KEYDB.id);
  const keyDrop = () => idbDel(KEYDB.id);

  /* ── 저장소 ────────────────────────────────────────────── */
  const LS = {
    done: 'morton.done.v1',        // v1 (읽기 전용 · 최초 1회 이전용)
    bm: 'morton.bookmarks.v1',     // v1 (읽기 전용 · 최초 1회 이전용)
    prog: 'morton.progress.v2',    // v2: 항목마다 [체크여부, 시각]
    prefs: 'morton.prefs.v1',
    last: 'morton.lastLesson.v1',
    split: 'morton.split.v1'
  };
  const load = (k, d) => { try { const v = localStorage.getItem(k); return v ? JSON.parse(v) : d; } catch (e) { return d; } };
  const save = (k, v) => { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) {} };

  /* ── 학습 상태 (완료 · 북마크) ────────────────────────────
     기기 간 동기화를 위해 항목마다 [1|0, 시각] 을 남긴다.
       1 = 체크됨, 0 = 해제됨(지움) — 해제도 기록으로 남겨야
       다른 기기의 옛 기록이 되살아나지 않는다(타임스탬프 병합). */
  function progLoad() {
    const saved = load(LS.prog, null);
    if (saved && saved.v === 2 && saved.done && saved.bm) return { done: saved.done, bm: saved.bm };
    // v1 → v2: 기존 기록은 시각 0 으로 둔다. 원격의 삭제 기록이 항상 이기고,
    // 원격에 없는 항목은 그대로 살아남는다(합집합).
    const done = {}, bm = {};
    const oldDone = load(LS.done, []);
    (Array.isArray(oldDone) ? oldDone : []).forEach((id) => { done[id] = [1, 0]; });
    const oldBm = load(LS.bm, {});
    Object.keys(oldBm || {}).forEach((lid) => {
      const arr = Array.isArray(oldBm[lid]) ? oldBm[lid] : [];
      const m = {};
      arr.forEach((c) => { m[c] = [1, 0]; });
      if (Object.keys(m).length) bm[lid] = m;
    });
    return { done, bm };
  }

  function progSave() { save(LS.prog, { v: 2, done: S.prog.done, bm: S.prog.bm }); }

  // 화면에서 쓰기 좋은 모양(Set · 레슨별 인덱스 배열)으로 바꾼다.
  function progRefresh() {
    const done = new Set();
    for (const id in S.prog.done) if (S.prog.done[id] && S.prog.done[id][0]) done.add(id);
    const bm = {};
    for (const lid in S.prog.bm) {
      const m = S.prog.bm[lid] || {};
      const arr = [];
      for (const c in m) if (m[c] && m[c][0]) arr.push(Number(c));
      if (arr.length) bm[lid] = arr.sort((a, b) => a - b);
    }
    S.done = done;
    S.bm = bm;
  }

  /* ── 상태 ──────────────────────────────────────────────── */
  const S = {
    data: null,
    lesson: null,
    active: -1,
    prog: progLoad(),
    done: new Set(),
    bm: {},
    prefs: Object.assign({ showEn: true, player: 'native' }, load(LS.prefs, {})),
    part: 0,
    query: '',
    bmOnly: false
  };
  progRefresh();
  progSave();   // v1 → v2 이전 결과를 바로 남겨 둔다

  /* ── Google OAuth (Identity Services) ──────────────────── */
  const CLIENT_ID = '944497639514-mbilikgppm98ppuc67scecff4ik3jqf3.apps.googleusercontent.com';
  const SCOPE = 'https://www.googleapis.com/auth/drive.readonly';
  const GT_KEY = 'morton.gtoken.v1';

  const GOOGLE = { client: null, token: '', exp: 0, state: 'out', pending: false, tries: 0 };

  function initGoogle() {
    if (GOOGLE.client) return true;
    const g = window.google;
    if (!g || !g.accounts || !g.accounts.oauth2 || typeof g.accounts.oauth2.initTokenClient !== 'function') return false;
    try {
      GOOGLE.client = g.accounts.oauth2.initTokenClient({
        client_id: CLIENT_ID,
        scope: SCOPE,
        callback: onToken,
        error_callback: onAuthError
      });
    } catch (e) {
      GOOGLE.client = null;
      return false;
    }
    return true;
  }

  function waitForGis() {
    if (initGoogle()) { updateAuthUI(); return; }
    if (++GOOGLE.tries > 60) return;
    setTimeout(waitForGis, 250);
  }

  function savedState() {
    if (GOOGLE.token && Date.now() < GOOGLE.exp) return 'in';
    return GOOGLE.token ? 'expired' : 'out';
  }

  function loadSavedToken() {
    try {
      const o = JSON.parse(sessionStorage.getItem(GT_KEY) || 'null');
      if (o && o.token && Number(o.exp) > Date.now() + 30000) {
        GOOGLE.token = o.token;
        GOOGLE.exp = Number(o.exp);
        GOOGLE.state = 'in';
      }
    } catch (e) {}
  }

  function persistToken() {
    try {
      if (GOOGLE.token) sessionStorage.setItem(GT_KEY, JSON.stringify({ token: GOOGLE.token, exp: GOOGLE.exp }));
      else sessionStorage.removeItem(GT_KEY);
    } catch (e) {}
  }

  function signIn() {
    if (GOOGLE.pending) return;
    if (!initGoogle()) {
      toast('Google 로그인 스크립트를 아직 못 불러왔어요. 잠시 뒤 다시 눌러 주세요.');
      return;
    }
    GOOGLE.pending = true;
    GOOGLE.state = 'pending';
    updateAuthUI();
    try {
      GOOGLE.client.requestAccessToken();
    } catch (e) {
      GOOGLE.pending = false;
      GOOGLE.state = savedState();
      updateAuthUI();
      toast('로그인 창을 열지 못했어요. 다시 시도해 주세요.');
      return;
    }
    setTimeout(() => {
      if (!GOOGLE.pending) return;
      GOOGLE.pending = false;
      GOOGLE.state = savedState();
      updateAuthUI();
    }, 90000);
  }

  function refreshToken() {
    if (GOOGLE.pending) return;
    if (!initGoogle()) { signIn(); return; }
    GOOGLE.pending = true;
    updateAuthUI();
    try {
      GOOGLE.client.requestAccessToken({ prompt: '' });
    } catch (e) {
      GOOGLE.pending = false;
      updateAuthUI();
      signIn();
      return;
    }
    setTimeout(() => {
      if (!GOOGLE.pending) return;
      GOOGLE.pending = false;
      GOOGLE.state = savedState();
      updateAuthUI();
    }, 60000);
  }

  function onToken(resp) {
    GOOGLE.pending = false;
    if (!resp || resp.error) {
      GOOGLE.state = savedState();
      if (GOOGLE.state === 'in') GOOGLE.state = 'expired';
      updateAuthUI();
      const code = (resp && resp.error) || '';
      if (code === 'access_denied') toast('이 계정에는 접근 권한이 없어요. Google Cloud 콘솔 Test users 에 계정을 추가해 주세요.');
      else if (code) toast('Google 로그인에 실패했어요. (' + code + ')');
      else toast('Google 로그인이 취소됐어요.');
      return;
    }
    GOOGLE.token = resp.access_token;
    GOOGLE.exp = Date.now() + (Number(resp.expires_in) || 3600) * 1000;
    GOOGLE.state = 'in';
    persistToken();
    sendToken();
    updateAuthUI();
    const v = $('video');
    const at = (v && v.dataset.src && !v.paused) ? v.currentTime : null;
    if (PLAYER.mode === 'native' && S.lesson) {
      loadNative(S.part, { seek: at != null ? at : 0, autoplay: at != null });
    } else {
      ensureNative();
    }
    toast('Google 연결됨 · 영상을 바로 재생할 수 있어요');
  }

  function onAuthError(err) {
    GOOGLE.pending = false;
    if (GOOGLE.token && Date.now() >= GOOGLE.exp) { GOOGLE.token = ''; GOOGLE.exp = 0; persistToken(); sendToken(); }
    GOOGLE.state = GOOGLE.token ? 'in' : 'out';
    updateAuthUI();
    const type = (err && (err.type || err.error)) || '';
    if (type === 'popup_closed') toast('로그인 창이 닫혔어요.');
    else if (type === 'popup_failed_to_open') toast('팝업이 차단됐어요. 이 사이트의 팝업을 허용해 주세요.');
    else toast('Google 로그인에 실패했어요. 다시 시도해 주세요.');
  }

  function signOut(withRevoke) {
    const old = GOOGLE.token;
    GOOGLE.token = '';
    GOOGLE.exp = 0;
    GOOGLE.state = 'out';
    persistToken();
    sendToken();
    if (withRevoke !== false && old) {
      try {
        if (window.google && google.accounts && google.accounts.oauth2 && google.accounts.oauth2.revoke) {
          google.accounts.oauth2.revoke(old, () => {});
        }
      } catch (e) {}
    }
    const v = $('video');
    if (v) clearNative();
    updateAuthUI();
  }

  function updateAuthUI() {
    const b = $('authBtn');
    if (!b) return;
    const lbl = b.querySelector('.lbl');
    const st = GOOGLE.pending ? 'pending' : GOOGLE.state;
    b.dataset.state = st;
    b.disabled = st === 'pending';
    if (st === 'pending') {
      if (lbl) lbl.textContent = '연결 중…';
      b.title = 'Google 로그인 진행 중';
    } else if (st === 'in') {
      if (lbl) lbl.textContent = 'Google 연결됨';
      b.title = 'Google 연결됨 · 누르면 남은 시간 확인';
    } else if (st === 'expired') {
      if (lbl) lbl.textContent = '다시 연결';
      b.title = 'Google 연결이 만료됐어요 · 눌러서 다시 연결';
    } else {
      if (lbl) lbl.textContent = 'Google 로그인';
      b.title = 'Google 계정으로 드라이브 영상 재생';
    }
    const so = $('gSignOut');
    if (so) so.hidden = !GOOGLE.token;
    updateNotice();
    updateSyncUI();
  }

  /* ── 서비스 워커 ───────────────────────────────────────── */
  const SW = { reg: null, controlling: false, failed: false, version: '' };

  async function setupServiceWorker() {
    if (!('serviceWorker' in navigator)) return;
    navigator.serviceWorker.addEventListener('message', onSwMessage);
    navigator.serviceWorker.addEventListener('controllerchange', () => {
      SW.controlling = !!navigator.serviceWorker.controller;
      sendToken();
      const v = $('video');
      if (PLAYER.mode === 'native' && S.lesson && v && !v.dataset.src) loadNative(S.part, { seek: 0, autoplay: false });
      updateNotice();
    });
    // 서비스 워커가 페이지를 제어하면 그때부터 drive-stream 요청을 가로챈다.
    SW.controlling = !!navigator.serviceWorker.controller;
    try {
      const reg = await navigator.serviceWorker.register('sw.js', { scope: './', updateViaCache: 'none' });
      SW.reg = reg;
      reg.update().catch(() => {});
      await navigator.serviceWorker.ready;
      SW.controlling = !!navigator.serviceWorker.controller;
      sendToken();
      const v = $('video');
      if (PLAYER.mode === 'native' && S.lesson && v && !v.dataset.src) loadNative(S.part, { seek: 0, autoplay: false });
      updateNotice();
    } catch (e) {
      SW.reg = null;
      SW.failed = true;
      if (PLAYER.mode === 'native') applyMode({ force: true, seek: 0 });
    }
  }

  function sendToken() {
    const c = navigator.serviceWorker && navigator.serviceWorker.controller;
    if (!c) return;
    try {
      if (GOOGLE.token) c.postMessage({ type: 'morton-token', token: GOOGLE.token, exp: GOOGLE.exp });
      else c.postMessage({ type: 'morton-token-clear' });
    } catch (e) {}
  }

  function onSwMessage(ev) {
    const d = (ev && ev.data) || {};
    if (d.type === 'morton-auth-required') {
      const had = !!GOOGLE.token;
      GOOGLE.token = '';
      GOOGLE.exp = 0;
      GOOGLE.pending = false;
      GOOGLE.state = had ? 'expired' : 'out';
      persistToken();
      PLAYER.error = '';
      updateAuthUI();
      if (had) toast('Google 연결이 만료됐어요. 다시 연결해 주세요.');
      return;
    }
    if (d.type === 'morton-sw-hello' || d.type === 'morton-sw-token') SW.version = d.version || SW.version;
  }

  /* ── 싱크 타이머 (드라이브 뷰어 폴백 전용) ─────────────── */
  const SYNC = {
    running: false,
    base: 0,
    t0: 0,
    speed: 1,
    raf: 0,
    autoScroll: true,
    active: -1,
    shownSec: -1
  };
  const nowMs = () => (typeof performance !== 'undefined' && performance.now ? performance.now() : Date.now());
  const syncElapsed = () => SYNC.running
    ? SYNC.base + (nowMs() - SYNC.t0) / 1000 * SYNC.speed
    : SYNC.base;

  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };
  const noop = () => {};

  const fmt = (s) => {
    s = Math.max(0, Math.round(s || 0));
    const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), sec = s % 60;
    return h ? `${h}:${String(m).padStart(2, '0')}:${String(sec).padStart(2, '0')}` : `${m}:${String(sec).padStart(2, '0')}`;
  };
  const esc = (s) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  const ICONS = {
    star: '<svg class="ic" viewBox="0 0 24 24" aria-hidden="true"><path d="m12 2 3.09 6.26L22 9.27l-5 4.87 1.18 6.88L12 17.77l-6.18 3.25L7 14.14 2 9.27l6.91-1.01L12 2z"/></svg>'
  };

  /* ── 토스트 ────────────────────────────────────────────── */
  let toastTimer = 0;
  function toast(msg) {
    let t = $('toast');
    if (!t) { t = el('div', 'toast'); t.id = 'toast'; document.body.appendChild(t); }
    t.textContent = msg;
    t.classList.add('on');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.remove('on'), 3200);
  }

  /* ── 잠금 화면 ─────────────────────────────────────────── */
  const lock = $('lock'), app = $('app'), pwInput = $('pw'), lockMsg = $('lockMsg'), unlockBtn = $('unlockBtn');

  async function tryUnlock(pw) {
    unlockBtn.disabled = true;
    lockMsg.textContent = '여는 중…';
    try {
      const { data, key } = await decryptBundle(pw);
      S.data = data;
      await keyStore(key);   // 다음 방문·새로고침부터는 비밀번호 없이 열린다
      await syncKeySetup(pw);   // 기기 간 동기화 키도 함께 만들어 둔다
      lockMsg.textContent = '';
      lock.hidden = true;
      app.hidden = false;
      boot();
    } catch (e) {
      lockMsg.textContent = e.code === 'BADPW' ? '비밀번호가 맞지 않습니다.' : (e.message || '열지 못했습니다.');
      pwInput.select();
    } finally {
      unlockBtn.disabled = false;
    }
  }

  $('lockForm').addEventListener('submit', (ev) => {
    ev.preventDefault();
    const pw = pwInput.value;
    if (pw) tryUnlock(pw);
  });

  /* ── 자동 잠금 해제 ──────────────────────────────────────
     저장된 키가 있으면 비밀번호 없이 바로 연다.
     복호화에 실패하면(키가 오래됐거나 data.enc 가 바뀜) 키를 지우고 잠금 화면을 보여준다. */
  async function autoUnlock() {
    const key = await keyLoad();
    if (!key) return false;
    lockMsg.textContent = '여는 중…';
    let data;
    try {
      data = await decryptWithKey(key, await fetchBundle());
    } catch (e) {
      await keyDrop();
      lockMsg.textContent = '';
      return false;
    }
    // 동기화 키까지 있어야 비밀번호 없이 바로 연다.
    // 동기화 키가 없으면 여기서 멈추고 잠금 화면을 보여 준다 — 그래야 기존 기기의
    // 완료 표시·북마크가 비밀번호 한 번으로 원격에 올라가기 시작한다.
    // (dataKey·완료 표시는 지우지 않는다. 비밀번호를 넣으면 그대로 살아 있다.)
    const synced = await syncKeyLoad();
    if (!synced) {
      S.data = null;
      lock.hidden = false;
      app.hidden = true;
      lockMsg.textContent = '기기 간 동기화를 켜기 위해 비밀번호를 한 번만 입력해 주세요.';
      pwInput.value = '';
      pwInput.focus();
      return false;
    }
    S.data = data;
    lockMsg.textContent = '';
    lock.hidden = true;
    app.hidden = false;
    boot();
    return true;
  }

  // 초기화 호출은 이 파일 맨 끝(IIFE 마지막)에서 한다 —
  // 모든 const 선언이 끝난 뒤여야 안전하다.

  $('lockBtn').addEventListener('click', () => {
    flushSync();
    syncStop(true);
    setFullscreen(false);
    openDrawer(false);
    signOut(false);   // Google 토큰도 함께 지운다
    keyDrop();        // 저장한 해제 키를 즉시 삭제 → 새로고침해도 비밀번호를 다시 묻는다
    syncKeyDrop();    // 동기화 키도 함께 삭제(비밀번호 없이는 원격에 접근하지 않는다)
    S.data = null; S.lesson = null;
    app.hidden = true; lock.hidden = false;
    pwInput.value = ''; lockMsg.textContent = '';
    pwInput.focus();
  });

  /* ── 부팅 ──────────────────────────────────────────────── */
  function boot() {
    document.body.classList.toggle('hide-en', !S.prefs.showEn);
    $('enToggle').setAttribute('aria-pressed', String(S.prefs.showEn));
    if (S.prefs.syncSpeed) {
      SYNC.speed = Number(S.prefs.syncSpeed) || 1;
      $('syncSpeed').value = String(SYNC.speed);
    }
    if (S.prefs.syncAutoscroll === false) SYNC.autoScroll = false;
    $('syncScroll').setAttribute('aria-pressed', String(SYNC.autoScroll));
    renderDrawer();
    updateProgress();
    bindOnce();
    bindVideo();
    updateAuthUI();
    const last = load(LS.last, null);
    const first = S.data.lessons[0];
    const target = (last && S.data.lessons.find((l) => l.id === last)) || first;
    if (target) selectLesson(target.id);
    startSync();
  }

  let bound = false;
  function bindOnce() {
    if (bound) return;
    bound = true;
    initSplit();
    $('drawerBtn').addEventListener('click', () => openDrawer(true));
    $('fsBtn').addEventListener('click', () => setFullscreen(!$('videoFrame').classList.contains('is-fs')));
    $('fsClose').addEventListener('click', () => setFullscreen(false));
    $('drawerClose').addEventListener('click', () => openDrawer(false));
    $('scrim').addEventListener('click', () => openDrawer(false));
    $('doneBtn').addEventListener('click', toggleDone);
    $('authBtn').addEventListener('click', onAuthClick);
    $('gSignOut').addEventListener('click', () => {
      signOut(true);
      openDrawer(false);
      toast('Google 연결을 해제했어요');
    });
    $('vnBtn').addEventListener('click', () => { const f = noticeAction; if (f) f(); });
    $('vnAlt').addEventListener('click', () => { const f = noticeAlt; if (f) f(); });
    $('syncChip').addEventListener('click', onSyncChip);
    if ($('syncForm')) $('syncForm').addEventListener('submit', onSyncEnable);
    $('modeBtn').addEventListener('click', switchMode);
    $('enToggle').addEventListener('click', () => {
      S.prefs.showEn = !S.prefs.showEn;
      document.body.classList.toggle('hide-en', !S.prefs.showEn);
      $('enToggle').setAttribute('aria-pressed', String(S.prefs.showEn));
      save(LS.prefs, S.prefs);
    });
    $('bmToggle').addEventListener('click', () => {
      S.bmOnly = !S.bmOnly;
      $('bmToggle').setAttribute('aria-pressed', String(S.bmOnly));
      renderSubs();
    });
    let timer = null;
    $('search').addEventListener('input', (e) => {
      clearTimeout(timer);
      const v = e.target.value.trim();
      timer = setTimeout(() => { S.query = v; renderSubs(); }, 120);
    });
    $('lessonSearch').addEventListener('input', renderDrawer);
    // 모바일: 자막 검색창 접기/펼치기
    $('searchToggle').addEventListener('click', () => {
      const tools = $('searchToggle').closest('.subs-tools');
      const open = !tools.classList.contains('is-search');
      tools.classList.toggle('is-search', open);
      $('searchToggle').setAttribute('aria-expanded', String(open));
      if (open) { $('search').focus(); }
      else if ($('search').value) { $('search').value = ''; S.query = ''; renderSubs(); }
    });
    // 재생 · 싱크 컨트롤
    $('syncPlay').addEventListener('click', togglePlay);
    $('syncReset').addEventListener('click', () => {
      if (isNative()) {
        const v = $('video');
        if (v && v.dataset.src) { try { v.currentTime = 0; } catch (e) {} }
      } else {
        setElapsed(partStart(S.part));
        syncApply(true);
      }
      updateSyncUI();
    });
    $('syncSpeed').addEventListener('change', (e) => {
      const v = Number(e.target.value) || 1;
      if (isNative()) {
        const vid = $('video');
        try { vid.playbackRate = v; } catch (err) {}
      } else {
        if (SYNC.running) { SYNC.base = syncElapsed(); SYNC.t0 = nowMs(); }
        SYNC.speed = v;
      }
      S.prefs.syncSpeed = v; save(LS.prefs, S.prefs);
      updateSyncUI();
    });
    $('syncScroll').addEventListener('click', () => {
      SYNC.autoScroll = !SYNC.autoScroll;
      $('syncScroll').setAttribute('aria-pressed', String(SYNC.autoScroll));
      S.prefs.syncAutoscroll = SYNC.autoScroll; save(LS.prefs, S.prefs);
      if (SYNC.autoScroll && S.active >= 0) {
        const row = $('subs').querySelector(`.cue[data-i="${S.active}"]`);
        if (row) scrollRowTo(row, 'top');
      }
    });
    $('resetBtn').addEventListener('click', () => {
      if (!confirm('학습 완료 표시를 모두 지울까요? (북마크는 그대로 남습니다)')) return;
      const t = Date.now();
      Object.keys(S.prog.done).forEach((id) => { if (S.prog.done[id][0]) S.prog.done[id] = [0, t]; });
      progSave(); progRefresh(); renderDrawer(); updateProgress(); syncDoneBtn();
      queueSync();
      toast('학습 완료 표시를 지웠어요');
    });
    document.addEventListener('keydown', (e) => {
      if (app.hidden) return;
      if (e.key === 'Escape') {
        const tools = $('searchToggle').closest('.subs-tools');
        if ($('videoFrame').classList.contains('is-fs')) setFullscreen(false);
        else if (tools && tools.classList.contains('is-search')) {
          tools.classList.remove('is-search');
          $('searchToggle').setAttribute('aria-expanded', 'false');
          if ($('search').value) { $('search').value = ''; S.query = ''; renderSubs(); }
        }
        else openDrawer(false);
        return;
      }
      if (e.target && /INPUT|TEXTAREA|SELECT/.test(e.target.tagName)) return;
      if (e.key === 'ArrowDown' || e.key === 'j') { e.preventDefault(); stepCue(1); }
      else if (e.key === 'ArrowUp' || e.key === 'k') { e.preventDefault(); stepCue(-1); }
      else if (e.key === 'b' || e.key === 'B') { if (S.active >= 0) toggleBookmark(S.active); }
      else if (e.key === '/') { e.preventDefault(); $('search').focus(); }
      else if (e.key === ' ' && isNative()) { e.preventDefault(); togglePlay(); }
    });
  }

  function onAuthClick() {
    if (GOOGLE.pending) return;
    if (GOOGLE.state === 'in') {
      const left = Math.max(0, Math.round((GOOGLE.exp - Date.now()) / 60000));
      if (left <= 8) { refreshToken(); return; }
      toast(`Google 연결됨 · 약 ${left}분 남았어요`);
      return;
    }
    if (GOOGLE.state === 'expired') { refreshToken(); return; }
    signIn();
  }

  /* ── 크게 보기(전체화면) ── */
  function setFullscreen(on) {
    const frame = $('videoFrame');
    frame.classList.toggle('is-fs', !!on);
    const b = $('fsBtn');
    b.setAttribute('aria-pressed', String(!!on));
    b.setAttribute('aria-label', on ? '크게 보기 닫기' : '크게 보기');
    b.title = on ? '크게 보기 닫기' : '크게 보기';
    $('fsClose').hidden = !on;
    document.body.classList.toggle('fs-lock', !!on);
  }

  /* ── 드로어 ───────────────────────────────────────────── */
  function openDrawer(open) {
    $('drawer').hidden = !open;
    $('scrim').hidden = !open;
    if (open) $('lessonSearch').focus();
  }

  function renderDrawer() {
    const q = ($('lessonSearch').value || '').trim().toLowerCase();
    const list = $('lessonList');
    list.textContent = '';
    const byId = new Map(S.data.lessons.map((l) => [l.id, l]));
    S.data.courses.forEach((c) => {
      const lessonsOfCourse = c.modules.flatMap((m) => m.lessons.map((id) => byId.get(id))).filter(Boolean);
      const visible = lessonsOfCourse.filter((l) => !q || (l.title + ' ' + (l.titleKo || '') + ' ' + l.no).toLowerCase().includes(q));
      if (q && !visible.length) return;
      list.appendChild(el('div', 'course-h', c.titleKo || c.title));
      c.modules.forEach((m) => {
        const items = m.lessons.map((id) => byId.get(id)).filter(Boolean)
          .filter((l) => !q || (l.title + ' ' + (l.titleKo || '') + ' ' + l.no).toLowerCase().includes(q));
        if (!items.length) return;
        list.appendChild(el('div', 'mod-h', m.titleKo || m.title));
        items.forEach((l) => {
          const row = el('div', 'lesson');
          if (S.lesson && l.id === S.lesson.id) row.classList.add('current');
          if (S.done.has(l.id)) row.classList.add('done');
          row.appendChild(el('span', 'no', l.no));
          const nm = el('span', 'nm');
          nm.appendChild(document.createTextNode(l.titleKo || l.title));
          const sub = el('small', null, l.title);
          nm.appendChild(sub);
          row.appendChild(nm);
          const tick = el('span', 'tick', '✓');
          tick.title = '학습 완료';
          tick.addEventListener('click', (ev) => {
            ev.stopPropagation();
            markDone(l.id, !S.done.has(l.id));
          });
          row.appendChild(tick);
          row.addEventListener('click', () => { selectLesson(l.id); openDrawer(false); });
          list.appendChild(row);
        });
      });
    });
  }

  function updateProgress() {
    const total = S.data.lessons.length;
    let cnt = 0;
    S.data.lessons.forEach((l) => { if (S.done.has(l.id)) cnt++; });
    $('progTxt').textContent = `${cnt}/${total}`;
    $('progBar').style.width = `${(cnt / total) * 100}%`;
  }

  function syncDoneBtn() {
    const on = S.lesson && S.done.has(S.lesson.id);
    const b = $('doneBtn');
    b.setAttribute('aria-pressed', String(!!on));
    const lbl = b.querySelector('.lbl');
    if (lbl) lbl.textContent = on ? '완료됨' : '완료';
  }

  function toggleDone() {
    if (!S.lesson) return;
    markDone(S.lesson.id, !S.done.has(S.lesson.id));
  }

  // 완료 표시를 바꾸고 저장 → 화면 갱신 → 기기 간 동기화(백그라운드)
  function markDone(id, on) {
    S.prog.done[id] = [on ? 1 : 0, Date.now()];
    progSave();
    progRefresh();
    renderDrawer();
    updateProgress();
    syncDoneBtn();
    queueSync();
  }

  /* ══ 플레이어 ═══════════════════════════════════════════ */
  const PLAYER = { mode: 'none', seek: null, error: '', raf: 0, shownSec: -1, g: 0 };
  let noticeAction = null, noticeAlt = null;

  const hasParts = () => !!(S.lesson && S.lesson.parts && S.lesson.parts.length);
  const isNative = () => PLAYER.mode === 'native';

  function partEdges() {
    const l = S.lesson;
    if (!l || !l.parts || l.parts.length < 2) return [];
    if (l._edges && l._edges.length === l.parts.length - 1) return l._edges;
    const e = []; let a = 0;
    for (let i = 0; i < l.parts.length - 1; i++) { a += Math.max(l.parts[i].dur || 0, 1); e.push(a); }
    l._edges = e;
    return e;
  }

  function partStart(k) {
    if (!k || k <= 0) return 0;
    const e = partEdges();
    return e[Math.min(k, e.length) - 1] || 0;
  }

  function partOfTime(t) {
    const e = partEdges();
    if (!e.length) return 0;
    let k = 0;
    for (let i = 0; i < e.length; i++) if (t >= e[i]) k = i + 1;
    return k;
  }

  // 큐 시각은 레슨 전체 누적 시간이지만 화면에는 각 파트 0:00 기준으로 보여 준다.
  function cueLocal(t) {
    return Math.max(0, t - partStart(partOfTime(t)));
  }

  function totalDur() {
    const l = S.lesson;
    if (!l || !l.parts || !l.parts.length) return 0;
    return l.parts.reduce((a, p) => a + Math.max(p.dur || 0, 1), 0);
  }

  function nativePossible() {
    return ('serviceWorker' in navigator) && !SW.failed;
  }

  function desiredMode() {
    if (!hasParts()) return 'none';
    if (S.prefs.player === 'drive') return 'drive';
    return nativePossible() ? 'native' : 'drive';
  }

  function applyMode(opts) {
    const o = opts || {};
    const next = desiredMode();
    const prev = PLAYER.mode;
    PLAYER.mode = next;
    const frame = $('videoFrame');
    frame.dataset.mode = next;
    frame.classList.toggle('has-video', next !== 'none');
    const mb = $('modeBtn');
    mb.hidden = next === 'none';
    mb.dataset.mode = next === 'drive' ? 'drive' : 'native';
    mb.querySelector('.lbl').textContent = next === 'drive' ? '드라이브 뷰어' : '기본 플레이어';
    mb.title = next === 'drive' ? '아이폰 기본 플레이어로 전환' : '드라이브 뷰어로 전환';
    $('openTab').hidden = next === 'none';
    $('fsBtn').hidden = next === 'none';

    if (next === 'none') {
      clearNative();
      $('frame').removeAttribute('src');
      $('parts').textContent = '';
      hideNotice();
      setFullscreen(false);
      updateSyncUI();
      return;
    }

    renderParts();
    if (next === 'native') {
      loadNative(S.part, { seek: o.seek != null ? o.seek : 0, autoplay: !!o.autoplay });
    } else {
      clearNative();
      loadDrive(S.part);
      setElapsed(partStart(S.part));
    }
    updateNotice();
    updateSyncUI();
  }

  function switchMode() {
    if (!hasParts()) return;
    const toDrive = PLAYER.mode !== 'drive';
    S.prefs.player = toDrive ? 'drive' : 'native';
    save(LS.prefs, S.prefs);
    S.active = -1;
    applyMode({ force: true, seek: 0 });
    toast(toDrive ? '드라이브 뷰어로 바꿨어요 (자막은 타이머로 맞춥니다)' : '기본 플레이어로 바꿨어요');
  }

  function renderParts() {
    const l = S.lesson, box = $('parts');
    box.textContent = '';
    if (!l || !l.parts) return;
    l.parts.forEach((pp, k) => {
      const b = el('button', 'part-btn', l.parts.length > 1 ? `${k + 1}부 · ${fmt(pp.dur)}` : `영상 · ${fmt(pp.dur)}`);
      if (k === S.part) b.classList.add('active');
      b.addEventListener('click', () => jumpToPart(k));
      box.appendChild(b);
    });
  }

  function clearNative() {
    const v = $('video');
    if (!v) return;
    stopLoop();
    try { v.pause(); } catch (e) {}
    v.removeAttribute('src');
    delete v.dataset.src;
    PLAYER.seek = null;
    try { v.load(); } catch (e) {}
  }

  function loadNative(i, o) {
    o = o || {};
    const l = S.lesson, v = $('video');
    if (!l || !l.parts || !l.parts[i]) return;
    if (i !== S.part) { S.part = i; renderParts(); }
    PLAYER.g = partStart(S.part) + (o.seek != null ? Math.max(0, o.seek) : 0);
    if (!GOOGLE.token || !SW.controlling) {
      clearNative();
      updateNotice();
      updateSyncUI();
      return;
    }
    PLAYER.error = '';
    const src = 'drive-stream/' + encodeURIComponent(l.parts[i].id);
    if (v.dataset.src !== src) {
      try { v.pause(); } catch (e) {}
      v.dataset.src = src;
      v.src = src;
      try { v.load(); } catch (e) {}
    }
    try { v.playbackRate = Number(S.prefs.syncSpeed) || 1; } catch (e) {}
    PLAYER.seek = o.seek != null ? o.seek : 0;
    applySeek();
    hideNotice();
    if (o.autoplay) {
      try {
        const pr = v.play();
        if (pr && pr.catch) pr.catch(() => toast('다음 파트를 불러왔어요. 재생을 한 번 눌러 주세요.'));
      } catch (e) {}
    }
    updateSyncUI();
  }

  function loadDrive(i) {
    const l = S.lesson;
    if (!l || !l.parts || !l.parts[i]) return;
    if (i !== S.part) { S.part = i; }
    renderParts();
    const p = l.parts[i];
    $('frame').src = `https://drive.google.com/file/d/${p.id}/preview`;
    $('openTab').href = `https://drive.google.com/file/d/${p.id}/view`;
    updateSyncUI();
  }

  function applySeek() {
    const v = $('video');
    if (!v || !v.dataset.src) return;
    const s = PLAYER.seek;
    if (s == null) return;
    if (v.readyState < 1) return;   // loadedmetadata 에서 다시 시도
    PLAYER.seek = null;
    try {
      const dur = isFinite(v.duration) ? v.duration : 0;
      const t = Math.max(0, dur ? Math.min(s, Math.max(0, dur - 0.2)) : s);
      if (Math.abs(v.currentTime - t) > 0.25) v.currentTime = t;
    } catch (e) {}
  }

  function ensureNative() {
    if (!isNative() || !hasParts() || !GOOGLE.token || !SW.controlling) return;
    if (PLAYER.error) return;
    const v = $('video');
    const want = 'drive-stream/' + encodeURIComponent(S.lesson.parts[S.part].id);
    if (v.dataset.src !== want) loadNative(S.part, { seek: 0 });
  }

  /* ── <video> 이벤트 ↔ 자막 ─────────────────────────────── */
  let videoBound = false;
  function bindVideo() {
    if (videoBound) return;
    videoBound = true;
    const v = $('video');
    v.addEventListener('play', () => { PLAYER.error = ''; hideNotice(); startLoop(); updateSyncUI(); });
    v.addEventListener('pause', () => { stopLoop(); tick(); updateSyncUI(); });
    v.addEventListener('timeupdate', () => { if (v.paused) tick(); });
    v.addEventListener('seeked', () => { tick(true); });
    v.addEventListener('loadedmetadata', () => { applySeek(); tick(true); });
    v.addEventListener('durationchange', applySeek);
    v.addEventListener('ratechange', updateSyncUI);
    v.addEventListener('ended', onEnded);
    v.addEventListener('error', onVideoError);
    v.addEventListener('progress', () => { /* 버퍼링 상태는 브라우저 컨트롤이 표시 */ });
  }

  function startLoop() {
    stopLoop();
    const step = () => {
      if (!isNative()) return;
      const v = $('video');
      tick();
      if (v && !v.paused && !v.ended) PLAYER.raf = requestAnimationFrame(step);
    };
    PLAYER.raf = requestAnimationFrame(step);
  }

  function stopLoop() {
    if (PLAYER.raf) cancelAnimationFrame(PLAYER.raf);
    PLAYER.raf = 0;
  }

  function tick(force) {
    if (!isNative()) return;
    const v = $('video');
    if (!v || !v.dataset.src) return;
    const g = partStart(S.part) + (v.currentTime || 0);
    PLAYER.g = g;
    paintAt(g, force);
    updateTimeUI(g);
  }

  function onEnded() {
    const l = S.lesson;
    if (!l || !l.parts) return;
    if (S.part < l.parts.length - 1) {
      const next = S.part + 2;
      loadNative(S.part + 1, { seek: 0, autoplay: true });
      toast(`${next}부로 이어서 재생`);
    } else {
      updateSyncUI();
    }
  }

  function onVideoError() {
    const v = $('video');
    if (!v || !v.dataset.src) return;
    PLAYER.error = 'media';
    const code = v.error ? v.error.code : 0;
    stopLoop();
    if (!GOOGLE.token || GOOGLE.state !== 'in') {
      showNotice({
        title: 'Google 연결이 필요해요',
        sub: '로그인하면 아이폰 기본 플레이어로 바로 재생됩니다.',
        action: 'Google 로그인',
        onAction: signIn,
        alt: '드라이브 뷰어로 보기',
        onAlt: useDriveMode
      });
    } else {
      showNotice({
        title: '영상을 불러오지 못했어요',
        sub: `연결을 갱신하거나 드라이브 뷰어로 열어 보세요. (오류 ${code})`,
        action: '다시 연결',
        onAction: signIn,
        alt: '드라이브 뷰어로 보기',
        onAlt: useDriveMode
      });
    }
  }

  function useDriveMode() {
    S.prefs.player = 'drive';
    save(LS.prefs, S.prefs);
    applyMode({ force: true, seek: 0 });
  }

  function jumpToPart(k) {
    const l = S.lesson;
    if (!l || !l.parts) return;
    k = Math.max(0, Math.min(l.parts.length - 1, k));
    if (isNative()) {
      const v = $('video');
      const playing = !!(v && !v.paused);
      S.active = -1;
      loadNative(k, { seek: 0, autoplay: playing });
    } else {
      S.active = -1;
      SYNC.active = -1;
      paintActive(-1);
      loadDrive(k);
      setElapsed(partStart(k));
      syncApply(true);
    }
    updateSyncUI();
  }

  /* ── 안내 오버레이 ─────────────────────────────────────── */
  function showNotice(o) {
    $('vnTitle').textContent = o.title || '';
    $('vnSub').textContent = o.sub || '';
    $('vnSub').hidden = !o.sub;
    const b = $('vnBtn');
    b.hidden = !o.action;
    b.textContent = o.action || '';
    noticeAction = o.onAction || null;
    const a = $('vnAlt');
    a.hidden = !o.alt;
    a.textContent = o.alt || '';
    noticeAlt = o.onAlt || null;
    $('videoNotice').hidden = false;
  }

  function hideNotice() {
    $('videoNotice').hidden = true;
    noticeAction = null;
    noticeAlt = null;
  }

  function updateNotice() {
    if (!isNative() || !hasParts()) { hideNotice(); return; }
    const v = $('video');
    if (!GOOGLE.token) {
      showNotice({
        title: 'Google로 로그인하면 아이폰 기본 플레이어로 재생됩니다',
        sub: '영상과 자막이 자동으로 맞춰지고, 줄을 누르면 그 장면으로 갑니다.',
        action: 'Google 로그인',
        onAction: signIn,
        alt: '드라이브 뷰어로 보기',
        onAlt: useDriveMode
      });
      return;
    }
    if (!SW.controlling) {
      if (nativePossible()) {
        showNotice({ title: '플레이어를 준비하는 중…', sub: '잠시만 기다려 주세요.' });
      } else {
        showNotice({
          title: '이 브라우저에서는 기본 플레이어를 쓸 수 없어요',
          sub: '드라이브 뷰어로 재생합니다.',
          action: '드라이브 뷰어로 보기',
          onAction: useDriveMode
        });
      }
      return;
    }
    if (PLAYER.error === 'media') return;
    if (!v || !v.dataset.src) { ensureNative(); return; }
    hideNotice();
  }

  /* ── 레슨 선택 ─────────────────────────────────────────── */
  function selectLesson(id) {
    const l = S.data.lessons.find((x) => x.id === id);
    if (!l) return;
    syncStop(true);
    stopLoop();
    S.lesson = l; S.active = -1; S.query = ''; S.bmOnly = false; S.part = 0;
    PLAYER.error = '';
    PLAYER.seek = null;
    PLAYER.g = 0;
    $('search').value = '';
    $('search').disabled = !l.cues || !l.cues.length;
    const toolsBox = $('searchToggle').closest('.subs-tools');
    if (toolsBox) toolsBox.classList.remove('is-search');
    $('searchToggle').setAttribute('aria-expanded', 'false');
    $('bmToggle').setAttribute('aria-pressed', 'false');
    save(LS.last, id);

    $('curTitle').textContent = `${l.no}. ${l.titleKo || l.title}`;
    const bits = [];
    if (l.courseKo) bits.push(l.courseKo);
    if (l.dur) bits.push(`영상 ${fmt(l.dur)}`);
    if (l.cues && l.cues.length) bits.push(`자막 ${l.cues.length}줄`);
    $('curMeta').textContent = bits.join(' · ');

    // 데스크톱용 레슨 정보 패널
    if ($('liKicker')) {
      $('liKicker').textContent = l.courseKo || l.course || 'Morten Vet Dentistry';
      $('liTitle').textContent = l.titleKo || l.title;
      $('liSub').textContent = l.titleKo && l.titleKo !== l.title ? l.title : '';
      const facts = [];
      facts.push(`${l.no}강`);
      if (l.parts && l.parts.length > 1) facts.push(`${l.parts.length}부`);
      if (l.dur) facts.push(fmt(l.dur));
      if (l.cues && l.cues.length) facts.push(`자막 ${l.cues.length}줄`);
      $('liFacts').textContent = facts.join(' · ');
    }
    syncDoneBtn();

    // 영상 — 레슨이 바뀌면 1부부터
    clearNative();
    $('frame').removeAttribute('src');
    applyMode({ force: true, seek: 0 });

    // 텍스트 레슨
    const tl = $('textLesson'), subs = $('subs');
    if (l.textHtml) {
      tl.innerHTML = l.textHtml;
      tl.hidden = false; subs.hidden = true;
      $('search').disabled = true;
      const c = $('subsCount'); if (c) c.textContent = '텍스트 레슨';
      const ph = $('videoEmpty'); if (ph) ph.innerHTML = '<p>이 레슨은 영상이 없는<br>텍스트 레슨입니다.</p>';
    } else {
      tl.hidden = true; tl.textContent = '';
      subs.hidden = false;
      const ph = $('videoEmpty'); if (ph) ph.innerHTML = '<p>왼쪽 목록에서 레슨을 고르면<br>여기에 영상이 나타납니다.</p>';
      renderSubs();
    }
    $('subs').scrollTop = 0;
    renderDrawer();
    updateSyncUI();
  }

  /* ── 자막 인덱스 ───────────────────────────────────────── */
  const lessonCues = () => (S.lesson && S.lesson.cues) || null;

  function lessonEnd() {
    const l = S.lesson; if (!l) return 0;
    const t = totalDur();
    if (t) return t;
    const c = l.cues;
    return c && c.length ? c[c.length - 1][0] + 5 : 0;
  }

  // t 에 해당하는 큐: cue.t <= t < nextCue.t (마지막 줄은 8초만 유지)
  function cueIndexAt(t) {
    const cues = lessonCues();
    if (!cues || !cues.length) return -1;
    if (t < cues[0][0]) return -1;
    let lo = 0, hi = cues.length - 1, ans = 0;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (cues[mid][0] <= t) { ans = mid; lo = mid + 1; }
      else hi = mid - 1;
    }
    if (ans === cues.length - 1 && t > cues[ans][0] + 8) return -1;
    return ans;
  }

  function setElapsed(t) {
    SYNC.base = Math.max(0, t || 0);
    SYNC.t0 = nowMs();
  }

  // 자막 패널 내부에서만 스크롤 (바깥 페이지는 흘리지 않음)
  function scrollRowTo(row, align) {
    const box = $('subs');
    if (!row || !box) return;
    const r = row.getBoundingClientRect(), b = box.getBoundingClientRect();
    const delta = r.top - b.top;
    const top = align === 'top'
      ? box.scrollTop + delta - 8
      : box.scrollTop + delta - (b.height - r.height) / 2;
    box.scrollTo({ top: Math.max(0, top), behavior: 'smooth' });
  }

  function paintActive(i, align) {
    const box = $('subs');
    box.querySelectorAll('.cue.active').forEach((n) => n.classList.remove('active'));
    if (i < 0) return;
    const row = box.querySelector(`.cue[data-i="${i}"]`);
    if (!row) return;
    row.classList.add('active');
    if (align) scrollRowTo(row, align);
  }

  function paintAt(t, force) {
    let i = cueIndexAt(t);
    // 다중 파트 레슨에서는 지금 재생 중인 파트에 속한 줄만 활성으로 둔다.
    // (파트 경계의 반올림 오차로 앞 파트 마지막 줄이 남아 보이는 것을 막는다)
    if (i >= 0 && hasParts()) {
      const cues = lessonCues();
      if (cues && partOfTime(cues[i][0]) !== S.part) i = -1;
    }
    if (i === S.active && !force) return;
    S.active = i;
    paintActive(i, SYNC.autoScroll ? 'top' : null);
  }

  /* ── 재생 ──────────────────────────────────────────────── */
  function togglePlay() {
    if (isNative()) {
      const v = $('video');
      if (!v.dataset.src) { ensureNative(); updateNotice(); return; }
      if (v.paused || v.ended) {
        if (v.ended) { try { v.currentTime = 0; } catch (e) {} }
        const pr = v.play();
        if (pr && pr.catch) pr.catch(() => toast('재생을 시작하지 못했어요. 한 번 더 눌러 주세요.'));
      } else {
        v.pause();
      }
      return;
    }
    syncPlayToggle();
  }

  /* ── 수동 타이머 (드라이브 뷰어 폴백) ──────────────────── */
  function syncApply(force) {
    const cues = lessonCues();
    if (!cues || !cues.length) { SYNC.active = -1; S.active = -1; paintActive(-1); return; }
    const i = cueIndexAt(syncElapsed());
    if (i === SYNC.active && !force) return;
    SYNC.active = i;
    const l = S.lesson;
    const multi = !!(l && l.parts && l.parts.length > 1);
    if (multi) {
      const kp = partOfTime(syncElapsed());
      if (kp !== S.part) loadDrive(kp);
    }
    const show = i >= 0 && (!multi || partOfTime(cues[i][0]) === S.part) ? i : -1;
    S.active = show;
    paintActive(show, show >= 0 && SYNC.autoScroll ? 'top' : null);
  }

  function updateSyncUI() {
    const l = S.lesson;
    const hasCues = !!(l && l.cues && l.cues.length) && !l.textHtml;
    const native = isNative();
    const v = $('video');
    const play = $('syncPlay');
    if (!play) return;
    play.disabled = native ? !hasParts() : !hasCues;
    $('syncReset').disabled = !hasParts();
    $('syncSpeed').disabled = !hasParts();
    $('syncScroll').disabled = !hasCues;
    const running = native ? (!!v && !!v.dataset.src && !v.paused && !v.ended) : SYNC.running;
    play.setAttribute('aria-pressed', String(running));
    const lbl = play.querySelector('.lbl');
    if (lbl) lbl.textContent = running ? '일시정지' : '재생';
    $('syncBar').classList.toggle('is-live', running);
    const want = native ? (v && v.playbackRate ? v.playbackRate : 1) : SYNC.speed;
    const sel = $('syncSpeed');
    if (sel && Math.abs(Number(sel.value) - want) > 0.01) {
      const opt = [...sel.options].find((o) => Math.abs(Number(o.value) - want) < 0.01);
      if (opt) sel.value = opt.value;
    }
    updateTimeUI();
  }

  function updateTimeUI(t) {
    const box = $('syncTime');
    if (!box) return;
    let val;
    if (t != null) val = t;
    else if (isNative()) {
      val = PLAYER.g || 0;
    } else val = syncElapsed();
    // 영상 플레이어는 파트마다 0:00부터 시작하므로 시계도 현재 파트 기준으로 보여 준다.
    const base = hasParts() ? partStart(S.part) : 0;
    const local = Math.max(0, val - base);
    const sec = Math.floor(local);
    if (sec === PLAYER.shownSec) return;
    PLAYER.shownSec = sec;
    box.textContent = fmt(local);
  }

  function syncLoop() {
    if (!SYNC.running) return;
    const end = lessonEnd();
    if (end && syncElapsed() >= end) {
      setElapsed(end);
      SYNC.running = false;
      SYNC.raf = 0;
      syncApply(true);
      updateSyncUI();
      return;
    }
    syncApply();
    updateSyncUI();
    SYNC.raf = requestAnimationFrame(syncLoop);
  }

  function syncPlayToggle() {
    const l = S.lesson;
    if (!l || !l.cues || !l.cues.length) return;
    if (SYNC.running) {
      SYNC.base = syncElapsed();
      SYNC.running = false;
      if (SYNC.raf) cancelAnimationFrame(SYNC.raf);
      SYNC.raf = 0;
      updateSyncUI();
      return;
    }
    const end = lessonEnd();
    if (end && syncElapsed() >= end - 0.2) setElapsed(partStart(S.part));
    else setElapsed(syncElapsed());
    SYNC.running = true;
    syncApply(true);
    updateSyncUI();
    SYNC.raf = requestAnimationFrame(syncLoop);
  }

  function syncStop(zero) {
    SYNC.running = false;
    if (SYNC.raf) cancelAnimationFrame(SYNC.raf);
    SYNC.raf = 0;
    SYNC.active = -1;
    setElapsed(zero === false ? SYNC.base : 0);
    updateSyncUI();
  }

  // 자막 줄(타임스탬프) 클릭 → 그 장면으로 이동
  function jumpToCue(i) {
    const l = S.lesson;
    if (!l || !l.cues || !l.cues[i]) return;
    const t = l.cues[i][0];

    if (isNative()) {
      const k = partOfTime(t);
      const local = Math.max(0, t - partStart(k));
      const v = $('video');
      const playing = !!(v && !v.paused && !v.ended);
      if (k !== S.part) {
        loadNative(k, { seek: local, autoplay: playing });
      } else if (v && v.dataset.src) {
        PLAYER.seek = local;
        applySeek();
      } else {
        ensureNative();
      }
      S.active = i;
      PLAYER.g = t;
      paintActive(i, SYNC.autoScroll ? 'top' : 'center');
      updateTimeUI(t);
      updateSyncUI();
      return;
    }

    if (l.parts && l.parts.length > 1) {
      const k = partOfTime(t);
      if (k !== S.part) loadDrive(k);
    }
    setElapsed(t);
    SYNC.active = i;
    S.active = i;
    paintActive(i, SYNC.autoScroll ? 'top' : 'center');
    updateSyncUI();
  }

  /* ── 자막 목록 ─────────────────────────────────────────── */
  function renderSubs() {
    const l = S.lesson, box = $('subs');
    box.textContent = '';
    if (!l) return;
    if (!l.cues || !l.cues.length) {
      box.appendChild(el('div', 'empty-subs', '이 레슨에는 자막이 없습니다.'));
      $('subsCount').textContent = '';
      return;
    }
    const q = S.query.toLowerCase();
    const myBm = new Set(S.bm[l.id] || []);
    let shown = 0;
    // 파트 경계 → 그 파트 첫 줄 위치. 파트마다 시각이 0:00부터 다시 시작한다.
    const edges = partEdges();
    const startAt = new Map();
    const tailParts = [];
    edges.forEach((t, k) => {
      const partNo = k + 2;
      const idx = l.cues.findIndex((c) => c[0] >= t);
      if (idx >= 0) {
        const arr = startAt.get(idx) || [];
        arr.push(partNo);
        startAt.set(idx, arr);
      } else {
        tailParts.push(partNo);   // 이 파트에는 자막이 없다(원본 자막 누락)
      }
    });
    l.cues.forEach((c, i) => {
      const [t, ko, en] = c;
      if (S.bmOnly && !myBm.has(i)) return;
      if (q && !(ko.toLowerCase().includes(q) || (en || '').toLowerCase().includes(q))) return;
      if (startAt.has(i) && !q && !S.bmOnly) {
        box.appendChild(el('div', 'part-div', `── ${startAt.get(i).join('·')}부 시작 ──`));
      }
      const row = el('div', 'cue');
      if (i === S.active) row.classList.add('active');
      if (myBm.has(i)) row.classList.add('bookmarked');
      row.dataset.i = String(i);
      const ts = el('div', 't', fmt(cueLocal(t)));
      const star = el('div', 'star');
      star.innerHTML = ICONS.star;
      star.setAttribute('role', 'button');
      star.setAttribute('aria-label', myBm.has(i) ? '북마크 해제' : '북마크');
      star.addEventListener('click', (ev) => { ev.stopPropagation(); toggleBookmark(i); });
      const txt = el('div', 'txt');
      const koEl = el('div', 'ko');
      koEl.innerHTML = q ? highlight(ko, q) : esc(ko);
      txt.appendChild(koEl);
      if (en) {
        const enEl = el('div', 'en');
        enEl.innerHTML = q ? highlight(en, q) : esc(en);
        txt.appendChild(enEl);
      }
      row.appendChild(ts); row.appendChild(star); row.appendChild(txt);
      row.addEventListener('click', () => jumpToCue(i));
      box.appendChild(row);
      shown++;
    });
    if (!shown) box.appendChild(el('div', 'empty-subs', S.bmOnly ? '북마크한 줄이 없습니다.' : '검색 결과가 없습니다.'));
    if (tailParts.length && !q && !S.bmOnly) {
      box.appendChild(el('div', 'part-div', `── ${tailParts.join('·')}부 시작 · 자막 없음 ──`));
    }
    $('subsCount').textContent = (S.query || S.bmOnly)
      ? `${shown} / ${l.cues.length}줄`
      : `${l.cues.length}줄`;
  }

  function highlight(text, q) {
    const safe = esc(text);
    const re = new RegExp(q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi');
    return safe.replace(re, (m) => `<mark>${m}</mark>`);
  }

  function stepCue(d) {
    const l = S.lesson; if (!l || !l.cues) return;
    let i = S.active + d;
    if (i < 0) i = 0;
    if (i >= l.cues.length) i = l.cues.length - 1;
    if (S.query || S.bmOnly) {
      const visible = [...$('subs').querySelectorAll('.cue')].map((n) => +n.dataset.i);
      if (!visible.length) return;
      const at = visible.indexOf(S.active);
      const next = at < 0 ? visible[0] : visible[Math.min(visible.length - 1, Math.max(0, at + d))];
      jumpToCue(next);
      return;
    }
    jumpToCue(i);
  }

  function toggleBookmark(i) {
    const l = S.lesson; if (!l) return;
    const on = !(S.bm[l.id] || []).includes(i);
    S.prog.bm[l.id] = S.prog.bm[l.id] || {};
    S.prog.bm[l.id][i] = [on ? 1 : 0, Date.now()];
    progSave();
    progRefresh();
    const row = $('subs').querySelector(`.cue[data-i="${i}"]`);
    if (row) row.classList.toggle('bookmarked', on);
    const star = row && row.querySelector('.star');
    if (star) star.setAttribute('aria-label', on ? '북마크 해제' : '북마크');
    if (S.bmOnly) renderSubs();
    queueSync();
  }

  /* ══ 기기 간 동기화 ═════════════════════════════════════
     비밀번호 하나로 폰·PC 가 같은 '완료'·'북마크'를 봅니다.
       · 비밀번호에서 PBKDF2 로 만든 AES-GCM 키로만 풀리는 암호문만 원격에 남습니다.
         (비밀번호·평문은 어디로도 보내지 않습니다. 원격에는 암호문만 있습니다.)
       · 항목마다 [체크여부, 시각] 을 기록하고 더 최신 기록을 채택합니다.
         해제도 기록이라 다른 기기의 옛 체크가 되살아나지 않습니다.
       · 원격은 무료 JSON 저장소(mantledb.sh)의 고정 경로 하나입니다.
     동기화 키를 만들려면 비밀번호가 필요하니, 자동 잠금 해제로 들어온 기기에서는
     잠금 목록 아래 '동기화 켜기'에 비밀번호를 한 번만 입력하면 됩니다. */
  const GSK = {
    url: 'https://mantledb.sh/v2/mrs-9f2ac7d1e4b8c6/state/progress',
    key: null,
    state: 'idle',     // idle | off | busy | ok | error | conflict
    lastOk: 0,
    inflight: null,
    timer: 0,
    started: false
  };

  function b64FromBytes(bytes) {
    let s = '';
    for (let i = 0; i < bytes.length; i += 0x8000) {
      s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    return btoa(s);
  }
  function bytesFromB64(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  // 비밀번호 → 동기화 키(AES-GCM, 암호화·복호화 둘 다).
  // 소금값은 모든 기기에서 같아야 같은 키가 나온다(고정 문자열의 SHA-256).
  async function deriveSyncKey(pw) {
    const salt = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode('morton.sync.v1')));
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: ITER, hash: 'SHA-256' },
      base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }

  // 비밀번호를 확인한 직후(잠금 해제·동기화 켜기)에만 호출된다.
  async function syncKeySetup(pw) {
    try {
      const k = await deriveSyncKey(pw);
      GSK.key = k;
      await idbPut(KEYDB.syncId, k);
      return true;
    } catch (e) { return false; }
  }
  async function syncKeyLoad() {
    GSK.key = await idbGet(KEYDB.syncId);
    return !!GSK.key;
  }
  function syncKeyDrop() {
    GSK.key = null;
    setSyncState('off');
    return idbDel(KEYDB.syncId);
  }

  /* ── 병합 ─────────────────────────────────────────────── */
  // 더 최신 기록을 쓰되, 시각이 같으면 해제(0) 쪽을 따른다.
  function pickEntry(a, b) {
    if (!a) return b ? [b[0], b[1]] : null;
    if (!b) return [a[0], a[1]];
    if (a[1] !== b[1]) return a[1] > b[1] ? [a[0], a[1]] : [b[0], b[1]];
    return [a[0] && b[0] ? 1 : 0, a[1]];
  }

  function pruneProg(p) {
    const cutoff = Date.now() - 120 * 864e5;   // 120일 지난 '해제' 기록은 정리
    for (const id in p.done) {
      const e = p.done[id];
      if (!e) { delete p.done[id]; continue; }
      if (!e[0] && e[1] < cutoff) delete p.done[id];
    }
    for (const lid in p.bm) {
      const m = p.bm[lid] || {};
      for (const c in m) if (!m[c][0] && m[c][1] < cutoff) delete m[c];
      if (!Object.keys(m).length) delete p.bm[lid];
    }
    return p;
  }

  function mergeProg(a, b) {
    const out = { done: {}, bm: {} };
    const da = a.done || {}, db = b.done || {};
    for (const id in da) { const e = pickEntry(da[id], db[id]); if (e) out.done[id] = e; }
    for (const id in db) if (!out.done[id]) out.done[id] = [db[id][0], db[id][1]];
    const lids = new Set(Object.keys(a.bm || {}).concat(Object.keys(b.bm || {})));
    lids.forEach((lid) => {
      const ma = (a.bm && a.bm[lid]) || {}, mb = (b.bm && b.bm[lid]) || {};
      const m = {};
      const cues = new Set(Object.keys(ma).concat(Object.keys(mb)));
      cues.forEach((c) => { const e = pickEntry(ma[c], mb[c]); if (e) m[c] = e; });
      if (Object.keys(m).length) out.bm[lid] = m;
    });
    return pruneProg(out);
  }

  // 병합 결과가 같은지 빠르게 비교하기 위한 문자열 서명
  function progSig(p) {
    const d = Object.keys(p.done).sort().map((k) => k + ':' + p.done[k][0] + ':' + p.done[k][1]).join(',');
    const b = Object.keys(p.bm).sort().map((lid) => {
      const m = p.bm[lid];
      return lid + '{' + Object.keys(m).sort().map((c) => c + ':' + m[c][0] + ':' + m[c][1]).join(',') + '}';
    }).join(',');
    return d + '|' + b;
  }

  /* ── 원격 ─────────────────────────────────────────────── */
  async function syncPull(key) {
    const res = await fetch(GSK.url + '?t=' + Date.now(), { cache: 'no-store', headers: { Accept: 'application/json' } });
    if (res.status === 404) return null;
    if (!res.ok) throw new Error('HTTP ' + res.status);
    let box;
    try { box = await res.json(); } catch (e) { return null; }
    if (!box || !box.ct || !box.iv) return null;
    let plain;
    try {
      plain = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: bytesFromB64(box.iv) }, key, bytesFromB64(box.ct));
    } catch (e) {
      const err = new Error('다른 비밀번호로 만든 동기화 기록입니다.');
      err.code = 'BADKEY';
      throw err;   // 복호화가 안 되면 원격을 덮어쓰지 않는다
    }
    try {
      const data = JSON.parse(new TextDecoder().decode(plain));
      if (!data || data.v !== 2) return null;
      return { done: data.done || {}, bm: data.bm || {} };
    } catch (e) { return null; }
  }

  async function syncPush(p, key) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const body = JSON.stringify({ v: 2, done: p.done, bm: p.bm });
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(body));
    const res = await fetch(GSK.url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ v: 1, iv: b64FromBytes(iv), ct: b64FromBytes(new Uint8Array(ct)) })
    });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    return true;
  }

  /* ── 동기화 실행 ──────────────────────────────────────── */
  async function syncOnce() {
    const key = GSK.key;
    if (!key) { setSyncState('off'); return; }
    if (GSK.inflight) return GSK.inflight;
    setSyncState('busy');
    const run = (async () => {
      try {
        let remote = null;
        try {
          remote = await syncPull(key);
        } catch (e) {
          setSyncState(e.code === 'BADKEY' ? 'conflict' : 'error');
          return;
        }
        const merged = mergeProg(S.prog, remote || { done: {}, bm: {} });
        const localSig = progSig(S.prog);
        const mergedSig = progSig(merged);
        if (mergedSig !== localSig) {
          S.prog = merged;
          progSave();
          progRefresh();
          renderDrawer();
          updateProgress();
          syncDoneBtn();
          if (S.lesson) renderSubs();
        }
        if (!remote || mergedSig !== progSig(remote)) await syncPush(merged, key);
        GSK.lastOk = Date.now();
        setSyncState('ok');
      } catch (e) {
        setSyncState('error');
      }
    })();
    GSK.inflight = run;
    try { await run; } finally { GSK.inflight = null; }
  }

  function queueSync(delay) {
    if (!GSK.key) return;
    clearTimeout(GSK.timer);
    GSK.timer = setTimeout(() => { syncOnce(); }, delay == null ? 700 : delay);
  }

  // 잠그기 직전: 대기 중인 변경을 한 번 밀어 보낸다(실패해도 잠금은 그대로 진행).
  function flushSync() {
    clearTimeout(GSK.timer);
    if (!GSK.key) return Promise.resolve();
    return syncOnce().catch(() => {});
  }

  /* ── 상태 표시 ────────────────────────────────────────── */
  function setSyncState(st) {
    GSK.state = st;
    const chip = $('syncChip');
    if (!chip) return;
    chip.dataset.state = st;
    const lbl = chip.querySelector('.sync-lbl');
    let text = '기기 간 동기화';
    if (st === 'off') text = '동기화 켜기 · 비밀번호 한 번';
    else if (st === 'busy') text = '동기화 중…';
    else if (st === 'error') text = '동기화 실패 · 다시 시도';
    else if (st === 'conflict') text = '다른 비밀번호 기록이 있음';
    else if (st === 'ok') {
      const d = new Date(GSK.lastOk || Date.now());
      text = '기기 간 동기화됨 · ' + String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0');
    }
    if (lbl) lbl.textContent = text;
    chip.title = st === 'off'
      ? '비밀번호를 한 번 넣으면 폰·PC 의 완료 표시와 북마크가 함께 맞춰집니다'
      : '완료 표시·북마크를 다른 기기와 맞춥니다 (눌러서 지금 동기화)';
    if (st !== 'off' && $('syncForm')) $('syncForm').hidden = true;
  }

  function onSyncChip() {
    if (GSK.state === 'conflict') {
      if (!confirm('다른 비밀번호로 만든 동기화 기록이 있어요.\n이 기기의 완료·북마크로 덮어쓸까요?')) return;
      (async () => {
        try {
          await syncPush(mergeProg(S.prog, { done: {}, bm: {} }), GSK.key);
          GSK.lastOk = Date.now();
          setSyncState('ok');
          toast('이 기기 기록으로 동기화했어요');
        } catch (e) { setSyncState('error'); }
      })();
      return;
    }
    if (!GSK.key) {
      const f = $('syncForm');
      if (!f) return;
      f.hidden = !f.hidden;
      if (!f.hidden) { const i = $('syncPw'); if (i) i.focus(); }
      return;
    }
    syncOnce().then(() => { if (GSK.state === 'ok') toast('동기화했어요'); });
  }

  // 자동 잠금 해제로 들어온 기기에서 동기화를 처음 켜는 곳(비밀번호 1회).
  async function onSyncEnable(ev) {
    ev.preventDefault();
    const inp = $('syncPw');
    const pw = inp ? inp.value.trim() : '';
    if (!pw) return;
    try {
      await decryptBundle(pw);   // data.enc 로 비밀번호가 맞는지 먼저 확인
    } catch (e) {
      toast('비밀번호가 맞지 않습니다');
      if (inp) { inp.value = ''; inp.focus(); }
      return;
    }
    const ok = await syncKeySetup(pw);
    if (inp) inp.value = '';
    if ($('syncForm')) $('syncForm').hidden = true;
    if (!ok) { toast('동기화를 켜지 못했습니다'); return; }
    toast('기기 간 동기화를 켰어요');
    setSyncState('busy');
    syncOnce();
  }

  /* ── 시작 · 트리거 ────────────────────────────────────── */
  function startSync() {
    if (!GSK.key) setSyncState('off');
    syncOnce();
    if (GSK.started) return;
    GSK.started = true;
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'visible' && GSK.key) queueSync(400);
    });
    window.addEventListener('focus', () => { if (GSK.key) queueSync(600); });
    window.addEventListener('online', () => { if (GSK.key) queueSync(300); });
  }

  /* ── 데스크톱 분할 리사이저 ──────────────────────────────
     왼쪽 영상과 오른쪽 자막 사이의 세로 핸들을 끌어 너비를 정한다.
     데스크톱(≥861px, 세로 2단 레이아웃)에서만 동작하고 모바일은 건드리지 않는다. */
  const SPLIT = { ratio: null, left: 0, drag: false };

  function splitParts() {
    const box = document.querySelector('.split');
    const sp = $('splitter');
    return box && sp ? { box, sp } : null;
  }

  function splitLimits(width) {
    const handle = 7;
    const avail = Math.max(0, width - handle);
    let min = 320;              // 영상 최소 너비
    let max = avail - 340;      // 자막 최소 너비
    if (max < min) { min = max = Math.round(avail / 2); }
    return { min: Math.max(0, min), max: Math.max(0, max), avail };
  }

  function applySplitPx(px, opts) {
    const p = splitParts();
    if (!p) return;
    const width = p.box.getBoundingClientRect().width;
    if (!width) return;
    const lim = splitLimits(width);
    const left = Math.round(Math.min(lim.max, Math.max(lim.min, px)));
    p.box.style.setProperty('--split-left', left + 'px');
    SPLIT.left = left;
    if (lim.avail > 0) {
      const pct = Math.round((left / lim.avail) * 100);
      p.sp.setAttribute('aria-valuenow', String(pct));
      p.sp.setAttribute('aria-valuetext', `영상 ${pct}%`);
      if (opts && opts.save) { SPLIT.ratio = left / lim.avail; save(LS.split, SPLIT.ratio); }
    }
  }

  function restoreSplit() {
    const p = splitParts();
    if (!p) return;
    if (!window.matchMedia('(min-width:861px)').matches) { p.box.style.removeProperty('--split-left'); return; }
    const width = p.box.getBoundingClientRect().width;
    if (!width) return;
    const lim = splitLimits(width);
    applySplitPx((SPLIT.ratio == null ? 0.52 : SPLIT.ratio) * lim.avail);
  }

  function initSplit() {
    const p = splitParts();
    if (!p) return;
    const { box, sp } = p;
    const saved = load(LS.split, null);
    SPLIT.ratio = (typeof saved === 'number' && saved > 0.05 && saved < 0.95) ? saved : null;
    const isDesktop = () => window.matchMedia('(min-width:861px)').matches;

    const onMove = (e) => {
      if (!SPLIT.drag) return;
      const r = box.getBoundingClientRect();
      applySplitPx(e.clientX - r.left - 3.5);
      if (e.cancelable) e.preventDefault();
    };
    const onUp = () => {
      if (!SPLIT.drag) return;
      SPLIT.drag = false;
      document.body.classList.remove('split-drag');
      sp.classList.remove('is-drag');
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
      window.removeEventListener('pointercancel', onUp);
      applySplitPx(SPLIT.left, { save: true });
    };

    sp.addEventListener('pointerdown', (e) => {
      if (!isDesktop()) return;
      if (e.button != null && e.button !== 0) return;
      e.preventDefault();
      SPLIT.drag = true;
      try { sp.focus({ preventScroll: true }); } catch (_) {}
      // 드래그 중에는 iframe/video 가 포인터를 가로채지 않게 body 클래스로 막는다.
      document.body.classList.add('split-drag');
      sp.classList.add('is-drag');
      try { sp.setPointerCapture(e.pointerId); } catch (_) {}
      window.addEventListener('pointermove', onMove);
      window.addEventListener('pointerup', onUp);
      window.addEventListener('pointercancel', onUp);
    });

    const reset = () => {
      const lim = splitLimits(box.getBoundingClientRect().width);
      applySplitPx(lim.avail * 0.52, { save: true });
    };
    sp.addEventListener('dblclick', reset);
    sp.addEventListener('keydown', (e) => {
      const step = e.shiftKey ? 48 : 16;
      if (e.key === 'ArrowLeft') { e.preventDefault(); applySplitPx(SPLIT.left - step, { save: true }); }
      else if (e.key === 'ArrowRight') { e.preventDefault(); applySplitPx(SPLIT.left + step, { save: true }); }
      else if (e.key === 'Enter' || e.key === 'Home') { e.preventDefault(); reset(); }
    });

    let rt = 0;
    window.addEventListener('resize', () => { clearTimeout(rt); rt = setTimeout(restoreSplit, 120); });
    restoreSplit();
  }

  /* ── 시작 ────────────────────────────────────────────────
     모든 선언이 끝난 지점에서 부트스트랩한다. (위쪽에서 호출하면
     아직 초기화되지 않은 const 를 건드려 TDZ 오류가 난다) */
  loadSavedToken();
  waitForGis();
  setupServiceWorker();
  autoUnlock();
})();
