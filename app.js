/* Morten 발치 학습 노트 — encrypted client-side app */
(() => {
  'use strict';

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
  const KEYDB = { name: 'morton.keys.v1', version: 1, store: 'keys', id: 'dataKey' };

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

  async function keyStore(key) {
    try { await idbRun('readwrite', (s) => s.put(key, KEYDB.id)); return true; } catch (e) { return false; }
  }
  async function keyLoad() {
    try { const k = await idbRun('readonly', (s) => s.get(KEYDB.id)); return k || null; } catch (e) { return null; }
  }
  async function keyDrop() {
    try { await idbRun('readwrite', (s) => s.delete(KEYDB.id)); return true; } catch (e) { return false; }
  }

  /* ── 저장소 ────────────────────────────────────────────── */
  const LS = {
    done: 'morton.done.v1',
    bm: 'morton.bookmarks.v1',
    prefs: 'morton.prefs.v1',
    last: 'morton.lastLesson.v1'
  };
  const load = (k, d) => { try { const v = localStorage.getItem(k); return v ? JSON.parse(v) : d; } catch (e) { return d; } };
  const save = (k, v) => { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) {} };

  /* ── 상태 ──────────────────────────────────────────────── */
  const S = {
    data: null,
    lesson: null,
    active: -1,
    done: new Set(load(LS.done, [])),
    bm: load(LS.bm, {}),
    prefs: Object.assign({ showEn: true }, load(LS.prefs, {})),
    part: 0,
    query: '',
    bmOnly: false
  };

  /* ── 싱크 타이머 ────────────────────────────────────────── */
  const SYNC = {
    running: false,
    base: 0,          // 일시정지/시작 시점의 경과 초
    t0: 0,            // 그 시점의 performance.now()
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

  const fmt = (s) => {
    s = Math.max(0, Math.round(s || 0));
    const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), sec = s % 60;
    return h ? `${h}:${String(m).padStart(2, '0')}:${String(sec).padStart(2, '0')}` : `${m}:${String(sec).padStart(2, '0')}`;
  };
  const esc = (s) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  // Lucide 스타일 16px 아이콘 (unicorn 글리프 대신 인라인 SVG)
  const ICONS = {
    star: '<svg class="ic" viewBox="0 0 24 24" aria-hidden="true"><path d="m12 2 3.09 6.26L22 9.27l-5 4.87 1.18 6.88L12 17.77l-6.18 3.25L7 14.14 2 9.27l6.91-1.01L12 2z"/></svg>'
  };

  /* ── 잠금 화면 ─────────────────────────────────────────── */
  const lock = $('lock'), app = $('app'), pwInput = $('pw'), lockMsg = $('lockMsg'), unlockBtn = $('unlockBtn');

  async function tryUnlock(pw) {
    unlockBtn.disabled = true;
    lockMsg.textContent = '여는 중…';
    try {
      const { data, key } = await decryptBundle(pw);
      S.data = data;
      await keyStore(key);   // 다음 방문·새로고침부터는 비밀번호 없이 열린다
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
    S.data = data;
    lockMsg.textContent = '';
    lock.hidden = true;
    app.hidden = false;
    boot();
    return true;
  }

  autoUnlock();

  $('lockBtn').addEventListener('click', () => {
    syncStop(true);
    setFullscreen(false);
    openDrawer(false);
    keyDrop();   // 저장한 해제 키를 즉시 삭제 → 새로고침해도 비밀번호를 다시 묻는다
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
    const last = load(LS.last, null);
    const first = S.data.lessons[0];
    const target = (last && S.data.lessons.find((l) => l.id === last)) || first;
    if (target) selectLesson(target.id);
  }

  let bound = false;
  function bindOnce() {
    if (bound) return;
    bound = true;
    $('drawerBtn').addEventListener('click', () => openDrawer(true));
    $('fsBtn').addEventListener('click', () => setFullscreen(!$('videoFrame').classList.contains('is-fs')));
    $('fsClose').addEventListener('click', () => setFullscreen(false));
    $('drawerClose').addEventListener('click', () => openDrawer(false));
    $('scrim').addEventListener('click', () => openDrawer(false));
    $('doneBtn').addEventListener('click', toggleDone);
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
    // 싱크 컨트롤
    $('syncPlay').addEventListener('click', syncPlayToggle);
    $('syncReset').addEventListener('click', syncReset);
    $('syncSpeed').addEventListener('change', (e) => {
      const v = Number(e.target.value) || 1;
      if (SYNC.running) { SYNC.base = syncElapsed(); SYNC.t0 = nowMs(); }
      SYNC.speed = v;
      S.prefs.syncSpeed = v; save(LS.prefs, S.prefs);
      updateSyncUI();
    });
    $('syncScroll').addEventListener('click', () => {
      SYNC.autoScroll = !SYNC.autoScroll;
      $('syncScroll').setAttribute('aria-pressed', String(SYNC.autoScroll));
      S.prefs.syncAutoscroll = SYNC.autoScroll; save(LS.prefs, S.prefs);
      if (SYNC.autoScroll && SYNC.active >= 0) syncApply(true);
    });
    $('resetBtn').addEventListener('click', () => {
      if (!confirm('학습 완료 표시를 모두 지울까요? (북마크는 그대로 남습니다)')) return;
      S.done.clear(); save(LS.done, []); renderDrawer(); updateProgress(); syncDoneBtn();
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
      if (e.target && /INPUT|TEXTAREA/.test(e.target.tagName)) return;
      if (e.key === 'ArrowDown' || e.key === 'j') { e.preventDefault(); stepCue(1); }
      else if (e.key === 'ArrowUp' || e.key === 'k') { e.preventDefault(); stepCue(-1); }
      else if (e.key === 'b' || e.key === 'B') { if (S.active >= 0) toggleBookmark(S.active); }
      else if (e.key === '/') { e.preventDefault(); $('search').focus(); }
    });
  }

  /* ── 크게 보기(전체화면) ──
     iframe 의 src 는 그대로 두고 컨테이너 클래스만 토글해 재생이 끊기지 않는다. */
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
            if (S.done.has(l.id)) S.done.delete(l.id); else S.done.add(l.id);
            save(LS.done, [...S.done]);
            row.classList.toggle('done');
            updateProgress(); syncDoneBtn(); renderDrawer();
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
    const n = S.lessons_done_count ? 0 : 0;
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
    if (S.done.has(S.lesson.id)) S.done.delete(S.lesson.id); else S.done.add(S.lesson.id);
    save(LS.done, [...S.done]);
    updateProgress(); syncDoneBtn(); renderDrawer();
  }

  /* ── 레슨 선택 ─────────────────────────────────────────── */
  function selectLesson(id) {
    const l = S.data.lessons.find((x) => x.id === id);
    if (!l) return;
    S.lesson = l; S.active = -1; S.query = ''; S.bmOnly = false; S.part = 0;
    syncStop(true);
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

    // 영상
    const frame = $('videoFrame'), iframe = $('video');
    const parts = l.parts || [];
    if (parts.length) {
      frame.classList.add('has-video');
      setPart(0);
    } else {
      frame.classList.remove('has-video');
      iframe.removeAttribute('src');
      $('parts').textContent = '';
      $('openTab').hidden = true;
    }
    $('openTab').hidden = !parts.length;
    $('fsBtn').hidden = !parts.length;
    if (!parts.length) setFullscreen(false);

    // 텍스트 레슨
    const tl = $('textLesson'), subs = $('subs');
    if (l.textHtml) {
      tl.innerHTML = l.textHtml;
      tl.hidden = false; subs.hidden = true;
      $('search').disabled = true;
      const c = $('subsCount'); if (c) c.textContent = '텍스트 레슨';
      const ph = $('videoEmpty'); if (ph) ph.innerHTML = '<p>이 레슨은 영상이 없는<br>텍스트 레슨입니다.</p>';
    } else {
      tl.hidden = true; tl.textContent = ''; subs.hidden = false;
      const ph = $('videoEmpty'); if (ph) ph.innerHTML = '<p>왼쪽 목록에서 레슨을 고르면<br>여기에 영상이 나타납니다.</p>';
      renderSubs();
    }
    $('subs').scrollTop = 0;
    renderDrawer();
  }

  function setPart(i) {
    const l = S.lesson; if (!l || !l.parts || !l.parts.length) return;
    i = Math.max(0, Math.min(l.parts.length - 1, i));
    S.part = i;
    const p = l.parts[i];
    $('video').src = `https://drive.google.com/file/d/${p.id}/preview`;
    $('openTab').href = `https://drive.google.com/file/d/${p.id}/view`;
    const box = $('parts');
    box.textContent = '';
    l.parts.forEach((pp, k) => {
      const b = el('button', 'part-btn', l.parts.length > 1 ? `${k + 1}부 · ${fmt(pp.dur)}` : `영상 · ${fmt(pp.dur)}`);
      if (k === i) b.classList.add('active');
      b.addEventListener('click', () => jumpToPart(k));
      box.appendChild(b);
    });
  }

  /* ── 자막 ──────────────────────────────────────────────── */
  function partOfTime(t) {
    const l = S.lesson;
    if (!l || !l.parts || l.parts.length < 2 || !l.partEdges) return 0;
    let k = 0;
    for (let i = 0; i < l.partEdges.length; i++) if (t >= l.partEdges[i]) k = i + 1;
    return k;
  }

  /* ── 싱크 타이머 동작 ──────────────────────────────────── */
  const lessonCues = () => (S.lesson && S.lesson.cues) || null;

  // 레슨 전체 길이 (파트 합계)
  function lessonEnd() {
    const l = S.lesson; if (!l) return 0;
    if (l.dur) return l.dur;
    const c = l.cues;
    return c && c.length ? c[c.length - 1][0] + 5 : 0;
  }

  // elapsed 에 해당하는 큐 인덱스: cue.t <= elapsed < nextCue.t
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
    return ans;
  }

  // 파트 k의 시작 시각 = 앞 파트들의 누적 길이(경계선)
  function partStart(k) {
    const l = S.lesson; if (!l || !l.parts || !l.parts.length) return 0;
    if (k <= 0) return 0;
    if (l.partEdges && l.partEdges[k - 1] != null) return l.partEdges[k - 1];
    let acc = 0;
    for (let i = 0; i < k && i < l.parts.length; i++) acc += Math.max(l.parts[i].dur || 0, 1);
    return acc;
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

  function syncApply(force) {
    const cues = lessonCues();
    if (!cues || !cues.length) { SYNC.active = -1; S.active = -1; paintActive(-1); return; }
    const i = cueIndexAt(syncElapsed());
    if (i === SYNC.active && !force) return;
    SYNC.active = i;
    // 파트는 타이머 시각 기준으로 판단 — 파트 경계를 넘으면 그 파트 영상으로 전환
    const l = S.lesson;
    const multi = !!(l && l.parts && l.parts.length > 1);
    if (multi) {
      const kp = partOfTime(syncElapsed());
      if (kp !== S.part) setPart(kp);
    }
    // 지금 보고 있는 파트에 속하지 않는 줄(이전 파트 꼬리)은 하이라이트하지 않음
    const show = i >= 0 && (!multi || partOfTime(cues[i][0]) === S.part) ? i : -1;
    S.active = show;
    paintActive(show, show >= 0 && SYNC.autoScroll ? 'top' : null);
  }

  function updateSyncUI() {
    const l = S.lesson;
    const hasCues = !!(l && l.cues && l.cues.length) && !l.textHtml;
    const play = $('syncPlay');
    if (!play) return;
    play.disabled = !hasCues;
    $('syncReset').disabled = !hasCues;
    $('syncSpeed').disabled = !hasCues;
    $('syncScroll').disabled = !hasCues;
    play.setAttribute('aria-pressed', String(SYNC.running));
    const playLbl = play.querySelector('.lbl');
    if (playLbl) playLbl.textContent = SYNC.running ? '일시정지' : '싱크 시작';
    $('syncBar').classList.toggle('is-live', SYNC.running);
    const t = syncElapsed();
    const sec = Math.floor(t);
    if (sec !== SYNC.shownSec) { SYNC.shownSec = sec; $('syncTime').textContent = fmt(t); }
  }

  function syncLoop() {
    if (!SYNC.running) return;
    const end = lessonEnd();
    if (end && syncElapsed() >= end) {
      setElapsed(end);
      SYNC.running = false;
      SYNC.raf = 0;
      syncApply();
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

  function syncReset() {
    setElapsed(partStart(S.part));
    syncApply(true);
    updateSyncUI();
  }

  function syncStop(zero) {
    SYNC.running = false;
    if (SYNC.raf) cancelAnimationFrame(SYNC.raf);
    SYNC.raf = 0;
    SYNC.active = -1;
    SYNC.shownSec = -1;
    setElapsed(zero === false ? SYNC.base : 0);
    updateSyncUI();
  }

  // 자막 줄(타임스탬프) 클릭 → 그 줄 시각으로 타이머 점프
  function jumpToCue(i) {
    const l = S.lesson;
    if (!l || !l.cues || !l.cues[i]) return;
    const t = l.cues[i][0];
    setElapsed(t);
    SYNC.active = i;
    S.active = i;
    paintActive(i, SYNC.autoScroll ? 'top' : 'center');
    if (l.parts && l.parts.length > 1) {
      const k = partOfTime(t);
      if (k !== S.part) setPart(k);
    }
    updateSyncUI();
  }

  // 파트 버튼 → 그 파트 경계 시각으로 타이머 이동
  function jumpToPart(k) {
    const l = S.lesson;
    if (!l || !l.parts || !l.parts.length) return;
    k = Math.max(0, Math.min(l.parts.length - 1, k));
    SYNC.active = -1;
    S.active = -1;
    paintActive(-1);
    setPart(k);
    setElapsed(partStart(k));
    syncApply(true);
    updateSyncUI();
  }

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
    const edges = l.partEdges || [];
    // 파트 경계가 되는 첫 큐 인덱스 계산
    const edgeIdx = new Map();
    edges.forEach((t, k) => {
      const idx = l.cues.findIndex((c) => c[0] >= t);
      if (idx > 0) edgeIdx.set(idx, { part: k + 2, t: l.cues[idx][0] });
    });
    l.cues.forEach((c, i) => {
      const [t, ko, en] = c;
      if (S.bmOnly && !myBm.has(i)) return;
      if (q && !(ko.toLowerCase().includes(q) || (en || '').toLowerCase().includes(q))) return;
      // 파트 경계 표시
      if (edgeIdx.has(i) && !q && !S.bmOnly) {
        const e = edgeIdx.get(i);
        box.appendChild(el('div', 'part-div', `── ${e.part}부 시작 · ${fmt(e.t)} ──`));
      }
      const row = el('div', 'cue');
      if (i === S.active) row.classList.add('active');
      if (myBm.has(i)) row.classList.add('bookmarked');
      row.dataset.i = String(i);
      const ts = el('div', 't', fmt(t));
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
    $('subsCount').textContent = (S.query || S.bmOnly)
      ? `${shown} / ${l.cues.length}줄`
      : `${l.cues.length}줄`;
  }

  function highlight(text, q) {
    const safe = esc(text);
    const re = new RegExp(q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi');
    return safe.replace(re, (m) => `<mark>${m}</mark>`);
  }

  function activate(i, scroll) {
    const l = S.lesson; if (!l || !l.cues || !l.cues[i]) return;
    S.active = i;
    const box = $('subs');
    box.querySelectorAll('.cue.active').forEach((n) => n.classList.remove('active'));
    const row = box.querySelector(`.cue[data-i="${i}"]`);
    if (row) {
      row.classList.add('active');
      if (scroll) scrollRowTo(row, 'center');
    }
    const k = partOfTime(l.cues[i][0]);
    if (l.parts && l.parts.length > 1 && k !== S.part) setPart(k);
  }

  function stepCue(d) {
    const l = S.lesson; if (!l || !l.cues) return;
    let i = S.active + d;
    if (i < 0) i = 0;
    if (i >= l.cues.length) i = l.cues.length - 1;
    if (S.query || S.bmOnly) {
      // 보이는 줄 중에서 이동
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
    const arr = new Set(S.bm[l.id] || []);
    if (arr.has(i)) arr.delete(i); else arr.add(i);
    S.bm[l.id] = [...arr].sort((a, b) => a - b);
    save(LS.bm, S.bm);
    const row = $('subs').querySelector(`.cue[data-i="${i}"]`);
    if (row) row.classList.toggle('bookmarked', arr.has(i));
    const star = row && row.querySelector('.star');
    if (star) star.setAttribute('aria-label', arr.has(i) ? '북마크 해제' : '북마크');
    if (S.bmOnly) renderSubs();
  }
})();
