/* Morten 학습 노트 — Google Drive 영상 스트림 프록시
 *
 * <video> 는 같은 출처의 가상 주소 ./drive-stream/<fileId> 를 재생하고,
 * 이 서비스 워커가 그 요청(특히 Range: bytes=…)을
 * https://www.googleapis.com/drive/v3/files/<id>?alt=media 로 Authorization 헤더와 함께 넘긴다.
 * 206 Partial Content·Content-Range·Content-Type 을 그대로 돌려주므로
 * iOS Safari 기본 플레이어가 탐색(seek)·일시정지·배속을 스스로 처리한다.
 *
 * 토큰은 페이지가 postMessage 로 보내 주며, 워커가 잠들었다 깨어나도 쓸 수 있도록
 * IndexedDB 에도 보관한다. 이 출처(GitHub Pages)는 학습 사이트 전용이라
 * IndexedDB 안의 access token 은 페이지 메모리와 같은 신뢰 경계에 있다.
 * 토큰은 1시간이면 만료되고, 만료 시 페이지가 알림을 받아 다시 연결한다.
 */
'use strict';

const SW_VERSION = '2026-12-03-1';
const STREAM_PATH = new URL('./drive-stream/', self.registration.scope).pathname;
const API_BASE = 'https://www.googleapis.com/drive/v3/files/';
const MEDIA_PARAMS = '?alt=media&supportsAllDrives=true';
const ID_RE = /^[A-Za-z0-9_-]{16,120}$/;

const DB_NAME = 'morton.sw.v1';
const DB_STORE = 'auth';
const TOKEN_ID = 'driveToken';

let memToken = null; // { token, exp } — 워커 생존 동안 쓰는 빠른 경로

/* ── IndexedDB ─────────────────────────────────────────── */
function idbOpen() {
  return new Promise((resolve, reject) => {
    let req;
    try { req = indexedDB.open(DB_NAME, 1); } catch (e) { reject(e); return; }
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(DB_STORE)) db.createObjectStore(DB_STORE);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error('IDB_OPEN'));
  });
}

function idbRun(mode, fn) {
  return idbOpen().then((db) => new Promise((resolve, reject) => {
    let tx;
    try { tx = db.transaction(DB_STORE, mode); } catch (e) { db.close(); reject(e); return; }
    let value;
    try { value = fn(tx.objectStore(DB_STORE)); } catch (e) { db.close(); reject(e); return; }
    tx.oncomplete = () => { db.close(); resolve(value && 'result' in value ? value.result : undefined); };
    tx.onerror = () => { db.close(); reject(tx.error || new Error('IDB_TX')); };
    tx.onabort = () => { db.close(); reject(tx.error || new Error('IDB_ABORT')); };
  }));
}

async function idbWrite(rec) {
  try { await idbRun('readwrite', (s) => s.put(rec, TOKEN_ID)); } catch (e) {}
}
async function idbRead() {
  try { return (await idbRun('readonly', (s) => s.get(TOKEN_ID))) || null; } catch (e) { return null; }
}
async function idbClear() {
  try { await idbRun('readwrite', (s) => s.delete(TOKEN_ID)); } catch (e) {}
}

/* ── 토큰 ─────────────────────────────────────────────── */
function fresh(rec) {
  return !!rec && !!rec.token && (!rec.exp || rec.exp - Date.now() > 5000);
}

async function currentToken() {
  if (fresh(memToken)) return memToken.token;
  const rec = await idbRead();
  if (fresh(rec)) { memToken = rec; return rec.token; }
  return '';
}

/* ── 수명 주기 ─────────────────────────────────────────── */
self.addEventListener('install', () => { self.skipWaiting(); });

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    try {
      const keys = await caches.keys();
      await Promise.all(keys.filter((k) => k.startsWith('morton-sw-')).map((k) => caches.delete(k)));
    } catch (e) {}
    await self.clients.claim();
  })());
});

/* ── 메시지 ────────────────────────────────────────────── */
self.addEventListener('message', (event) => {
  const data = event.data || {};
  if (data.type === 'morton-token') {
    const token = String(data.token || '');
    const exp = Number(data.exp) || 0;
    memToken = token ? { token, exp } : null;
    if (token) idbWrite({ token, exp }); else idbClear();
    if (event.source && event.source.postMessage) {
      event.source.postMessage({ type: 'morton-sw-token', ok: !!token, version: SW_VERSION });
    }
    return;
  }
  if (data.type === 'morton-token-clear') {
    memToken = null;
    idbClear();
    return;
  }
  if (data.type === 'morton-hello') {
    if (event.source && event.source.postMessage) {
      event.source.postMessage({ type: 'morton-sw-hello', version: SW_VERSION });
    }
  }
});

/* ── 스트림 프록시 ──────────────────────────────────────── */
self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET' && req.method !== 'HEAD') return;

  let url;
  try { url = new URL(req.url); } catch (e) { return; }
  if (url.origin !== self.location.origin) return;
  if (!url.pathname.startsWith(STREAM_PATH)) return;

  const id = url.pathname.slice(STREAM_PATH.length).split('/')[0];
  if (!ID_RE.test(id)) return;

  event.respondWith(handleStream(req, id));
});

async function handleStream(req, fileId) {
  const token = await currentToken();
  if (!token) {
    notifyAuth('missing');
    return textResponse(401, 'Google 로그인이 필요합니다.');
  }

  const headers = new Headers();
  headers.set('Authorization', 'Bearer ' + token);
  const range = req.headers.get('range');
  if (range) headers.set('Range', range);
  const ifRange = req.headers.get('if-range');
  if (ifRange) headers.set('If-Range', ifRange);

  let up;
  try {
    up = await fetch(API_BASE + encodeURIComponent(fileId) + MEDIA_PARAMS, {
      method: 'GET',
      headers,
      cache: 'no-store',
      redirect: 'follow'
    });
  } catch (e) {
    return textResponse(502, '영상 서버에 연결하지 못했습니다.');
  }

  if (up.status === 401 || up.status === 403) {
    memToken = null;
    idbClear();
    notifyAuth('expired');
    return textResponse(up.status, 'Google 연결이 만료되었습니다.');
  }
  if (!up.ok && up.status !== 206) {
    return textResponse(up.status, '영상을 불러오지 못했습니다. (' + up.status + ')');
  }

  const out = new Headers();
  out.set('Content-Type', up.headers.get('Content-Type') || 'video/mp4');
  out.set('Accept-Ranges', 'bytes');
  out.set('Cache-Control', 'private, max-age=0, no-transform');
  ['Content-Length', 'Content-Range', 'ETag', 'Last-Modified'].forEach((k) => {
    const v = up.headers.get(k);
    if (v) out.set(k, v);
  });

  if (req.method === 'HEAD') {
    try { await up.body?.cancel(); } catch (e) {}
    return new Response(null, { status: up.status, statusText: up.statusText, headers: out });
  }

  // 상태 코드(200/206)와 헤더를 그대로 넘겨야 <video> 가 구간 재생을 이어 간다.
  return new Response(up.body, { status: up.status, statusText: up.statusText, headers: out });
}

function textResponse(status, message) {
  return new Response(message, {
    status,
    headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' }
  });
}

async function notifyAuth(reason) {
  try {
    const list = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    list.forEach((c) => {
      try { c.postMessage({ type: 'morton-auth-required', reason: reason || '' }); } catch (e) {}
    });
  } catch (e) {}
}
