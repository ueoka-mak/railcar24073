// トロッコ大脱出！ API
//  GET  /api/trolley/negotiate?room=ABCD&uid=xxxx  … Web PubSub 接続URL（その部屋のグループにだけ参加・送信できる権限）
//  GET  /api/trolley/ranking?board=endless-1       … 上位30件
//  POST /api/trolley/ranking {board,name,value}    … 登録
//  POST /api/trolley/log                            … アクセス記録（イベントをまとめて受け取る）
//  GET  /api/trolley/stats?days=7&key=…             … 集計（STATS_KEY を知っている人だけ）
//
// 不正アクセス・大量アクセス対策（お金のかかる処理の前で、安く断る）
//  1. ALLOWED_ORIGINS … 自分のサイト以外のOriginからの呼び出しを 403
//  2. IPごとの回数制限 … 1分あたり negotiate 12回 / ranking取得 40回 / 登録 6回 を超えたら 429
//  3. インスタンス全体の上限 … 1分あたり GLOBAL_PER_MIN 回を超えたら 503（Web PubSub・Table に触れずに返す）
//  4. 本文サイズ 1KB まで、値の範囲チェック
//  5. ランキング取得は 20秒キャッシュ（Table の読み取りを減らす）
const { app } = require('@azure/functions');
const { WebPubSubServiceClient } = require('@azure/web-pubsub');
const { TableClient } = require('@azure/data-tables');

const HUB = process.env.TROLLEY_HUB || 'trolley';
const TABLE = process.env.TROLLEY_TABLE || 'TrolleyRanking';
const ORIGINS = (process.env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim().replace(/\/$/, '')).filter(Boolean);
const GLOBAL_PER_MIN = Number(process.env.GLOBAL_PER_MIN || 600);
const LIMITS = { negotiate: 12, rankGet: 40, rankPost: 6, log: 20, stats: 20 };

/* ---------- 回数制限（インスタンスのメモリ内。インスタンス数は上限設定で絞る前提） ---------- */
const hits = new Map(); let globalWin = { t: 0, n: 0 };
function clientIp(req) {
  const xf = req.headers.get('x-forwarded-for') || req.headers.get('x-azure-clientip') || req.headers.get('client-ip') || '';
  let ip = xf.split(',')[0].trim();
  const br = ip.match(/^\[([^\]]+)\]/); if (br) return br[1];            // [IPv6]:port
  if (/^\d+\.\d+\.\d+\.\d+:\d+$/.test(ip)) ip = ip.replace(/:\d+$/, ''); // IPv4:port
  return ip || 'unknown';
}
/* 社内IPの判定：EXCLUDE_IPS にカンマ区切りで指定（例 203.0.113.10, 198.51.100.0/24, 2001:db8:1234::/48）
   一致したアクセスは「社内」の印をつけて保存し（IPアドレス自体は保存しない）、集計では標準で除外する */
const ip4 = ip => { const m = ip.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/); return m ? ((+m[1] << 24) >>> 0) + (+m[2] << 16) + (+m[3] << 8) + (+m[4]) : null; };
const ip6 = ip => { if (!ip.includes(':')) return null; let [h, t] = ip.split('::'); const a = h ? h.split(':') : [], b = t !== undefined ? (t ? t.split(':') : []) : null;
  const parts = b === null ? a : [...a, ...Array(8 - a.length - b.length).fill('0'), ...b]; if (parts.length !== 8) return null; return parts.map(x => parseInt(x || '0', 16).toString(2).padStart(16, '0')).join(''); };
const EXCLUDE = (process.env.EXCLUDE_IPS || '').split(',').map(s => s.trim()).filter(Boolean).map(r => {
  const [addr, bits] = r.split('/');
  if (ip4(addr) != null) { const n = bits == null ? 32 : +bits; const mask = n === 0 ? 0 : (~0 << (32 - n)) >>> 0; return { v: 4, net: (ip4(addr) & mask) >>> 0, mask }; }
  const b6 = ip6(addr); if (b6) { const n = bits == null ? 128 : +bits; return { v: 6, pre: b6.slice(0, n) }; }
  return null; }).filter(Boolean);
function isInternal(ip) {
  if (!EXCLUDE.length) return false;
  const mapped = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i); if (mapped) ip = mapped[1];
  const v4 = ip4(ip); if (v4 != null) return EXCLUDE.some(r => r.v === 4 && ((v4 & r.mask) >>> 0) === r.net);
  const b6 = ip6(ip); if (b6) return EXCLUDE.some(r => r.v === 6 && b6.startsWith(r.pre));
  return false;
}
function limited(req, kind) {
  const now = Date.now(), min = Math.floor(now / 60000);
  if (globalWin.t !== min) globalWin = { t: min, n: 0 };
  if (++globalWin.n > GLOBAL_PER_MIN) return { status: 503, headers: { 'Retry-After': '60' }, jsonBody: { error: 'busy' } };
  const key = kind + '|' + clientIp(req);
  let h = hits.get(key);
  if (!h || h.t !== min) { h = { t: min, n: 0 }; hits.set(key, h); }
  if (++h.n > LIMITS[kind]) return { status: 429, headers: { 'Retry-After': '60' }, jsonBody: { error: 'too many requests' } };
  if (hits.size > 20000) { for (const [k, v] of hits) if (v.t !== min) hits.delete(k); }   // メモリを食い続けないように掃除
  return null;
}
function badOrigin(req) {
  if (!ORIGINS.length) return null;
  const o = (req.headers.get('origin') || req.headers.get('referer') || '').replace(/\/$/, '');
  if (ORIGINS.some(a => o === a || o.startsWith(a + '/'))) return null;
  return { status: 403, jsonBody: { error: 'forbidden' } };
}
const guard = (req, kind) => badOrigin(req) || limited(req, kind);

let table = null, tableReady = null;
function getTable() {
  if (!table) { table = TableClient.fromConnectionString(process.env.RANKING_STORAGE, TABLE); tableReady = table.createTable().catch(() => {}); }
  return tableReady.then(() => table);
}
let pubsub = null;
const getPubSub = () => pubsub || (pubsub = new WebPubSubServiceClient(process.env.WEBPUBSUB_CONNECTION, HUB));

app.http('trolleyNegotiate', {
  methods: ['GET'], authLevel: 'anonymous', route: 'trolley/negotiate',
  handler: async (req) => {
    const ng = guard(req, 'negotiate'); if (ng) return ng;
    const room = (req.query.get('room') || '').toUpperCase();
    const uid = (req.query.get('uid') || '').replace(/[^\w-]/g, '').slice(0, 40);
    if (!/^[A-Z0-9]{4}$/.test(room) || uid.length < 4) return { status: 400, jsonBody: { error: 'bad request' } };
    const group = 'trolley-' + room;
    const tok = await getPubSub().getClientAccessToken({
      userId: uid,
      roles: [`webpubsub.joinLeaveGroup.${group}`, `webpubsub.sendToGroup.${group}`],
      expirationTimeInMinutes: 60
    });
    return { jsonBody: { url: tok.url, group } };
  }
});

// ボード名：endless-1 / endless-2（距離m・大きいほど上位）、ta-1-01〜ta-2-18（タイムms・小さいほど上位）
const BOARD = /^(endless-[12]|ta-[12]-(0[1-9]|1[0-8]))$/;
const pad = (n, w) => String(n).padStart(w, '0');
const cache = new Map(); // board -> {t, items}

app.http('trolleyRanking', {
  methods: ['GET', 'POST'], authLevel: 'anonymous', route: 'trolley/ranking',
  handler: async (req) => {
    if (req.method === 'GET') {
      const ng = guard(req, 'rankGet'); if (ng) return ng;
      const board = req.query.get('board') || '';
      if (!BOARD.test(board)) return { status: 400, jsonBody: { error: 'bad board' } };
      const c = cache.get(board);
      if (c && Date.now() - c.t < 20000) return { jsonBody: { items: c.items }, headers: { 'Cache-Control': 'public, max-age=20' } };
      const t = await getTable(); const items = [];
      // RowKey を「上位ほど小さい文字列」にしているので、パーティション内を先頭から読むだけで順位順になる
      const it = t.listEntities({ queryOptions: { filter: `PartitionKey eq '${board}'`, select: ['Name', 'Value'] } });
      for await (const e of it) { items.push({ name: e.Name, value: e.Value }); if (items.length >= 30) break; }
      cache.set(board, { t: Date.now(), items });
      return { jsonBody: { items }, headers: { 'Cache-Control': 'public, max-age=20' } };
    }
    const ng = guard(req, 'rankPost'); if (ng) return ng;
    if (Number(req.headers.get('content-length') || 0) > 1024) return { status: 413 };
    let txt; try { txt = await req.text(); } catch { return { status: 400 }; }
    if (txt.length > 1024) return { status: 413 };
    let b; try { b = JSON.parse(txt); } catch { return { status: 400 }; }
    const board = String(b.board || ''), value = Math.floor(Number(b.value));
    const name = String(b.name || '').replace(/[\u0000-\u001f<>&"'\\]/g, '').trim().slice(0, 21) || 'ななしの冒険者';
    if (!BOARD.test(board) || !Number.isFinite(value)) return { status: 400, jsonBody: { error: 'bad request' } };
    const isTa = board.startsWith('ta-');
    // ありえない値をはじく（タイムは15秒〜10分、距離は30万mまで）
    if (isTa ? (value < 15000 || value > 600000) : (value < 1 || value > 300000)) return { status: 400, jsonBody: { error: 'out of range' } };
    // 上位30件に入らない記録は保存しない（テーブルが無駄に増えない）
    const c = cache.get(board);
    if (c && c.items.length >= 30) { const last = c.items[c.items.length - 1].value; if (isTa ? value >= last : value <= last) return { status: 200, jsonBody: { ok: true, ranked: false } }; }
    const t = await getTable();
    const key = isTa ? pad(value, 10) : pad(9999999999 - value, 10);
    await t.createEntity({ partitionKey: board, rowKey: `${key}_${Date.now()}_${Math.floor(Math.random() * 1e6)}`, Name: name, Value: value });
    cache.delete(board);
    return { status: 201, jsonBody: { ok: true } };
  }
});


/* =========================================================
   アクセス記録
   - PartitionKey = 日付（日本時間 yyyyMMdd）、RowKey = 時刻＋乱数
   - IPアドレスは保存しない。ブラウザ・OS・端末の種類はユーザーエージェントからサーバー側で判定
   ========================================================= */
const LOG_TABLE = process.env.TROLLEY_LOG_TABLE || 'TrolleyLog';
const EVENTS = new Set(['visit', 'start', 'clear', 'over', 'ending', 'room', 'death']);
let logTable = null, logReady = null;
function getLogTable() {
  if (!logTable) { logTable = TableClient.fromConnectionString(process.env.RANKING_STORAGE, LOG_TABLE); logReady = logTable.createTable().catch(() => {}); }
  return logReady.then(() => logTable);
}
function jst(d) { const t = new Date(d.getTime() + 9 * 3600e3); return { day: t.toISOString().slice(0, 10).replace(/-/g, ''), hm: t.toISOString().slice(11, 23).replace(/[:.]/g, ''), hour: t.getUTCHours() }; }
function parseUA(ua, tp) {
  let browser = 'その他', os = 'その他', device = 'PC';
  if (/Line\//i.test(ua)) browser = 'LINE';
  else if (/FBAN|FBAV/.test(ua)) browser = 'Facebook';
  else if (/Instagram/.test(ua)) browser = 'Instagram';
  else if (/EdgA?\/|EdgiOS/.test(ua)) browser = 'Edge';
  else if (/OPR\/|Opera/.test(ua)) browser = 'Opera';
  else if (/SamsungBrowser/.test(ua)) browser = 'Samsung';
  else if (/CriOS/.test(ua)) browser = 'Chrome';
  else if (/FxiOS|Firefox\//.test(ua)) browser = 'Firefox';
  else if (/Chrome\//.test(ua)) browser = 'Chrome';
  else if (/Safari\//.test(ua) && /Version\//.test(ua)) browser = 'Safari';
  else if (/iPhone|iPad/.test(ua)) browser = 'iOSアプリ内';
  if (/iPhone|iPod/.test(ua)) os = 'iOS';
  else if (/iPad/.test(ua) || (/Macintosh/.test(ua) && tp > 1)) os = 'iPadOS';
  else if (/Android/.test(ua)) os = 'Android';
  else if (/Windows/.test(ua)) os = 'Windows';
  else if (/Macintosh|Mac OS X/.test(ua)) os = 'macOS';
  else if (/CrOS/.test(ua)) os = 'ChromeOS';
  else if (/Linux/.test(ua)) os = 'Linux';
  if (/iPhone|iPod/.test(ua) || (/Android/.test(ua) && /Mobile/.test(ua))) device = 'スマホ';
  else if (os === 'iPadOS' || /Android/.test(ua)) device = 'タブレット';
  return { browser, os, device };
}
const str = (v, n) => String(v == null ? '' : v).replace(/[\u0000-\u001f]/g, '').slice(0, n);
const num = v => (Number.isFinite(Number(v)) ? Math.round(Number(v)) : 0);

app.http('trolleyLog', {
  methods: ['POST'], authLevel: 'anonymous', route: 'trolley/log',
  handler: async (req) => {
    const ng = guard(req, 'log'); if (ng) return ng;
    if (Number(req.headers.get('content-length') || 0) > 8192) return { status: 413 };
    let txt; try { txt = await req.text(); } catch { return { status: 400 }; }
    if (txt.length > 8192) return { status: 413 };
    let arr; try { arr = JSON.parse(txt); } catch { return { status: 400 }; }
    if (!Array.isArray(arr)) return { status: 400 };
    const ua = str(req.headers.get('user-agent'), 300);
    const t = await getLogTable(); const now = new Date(); const { day, hm } = jst(now);
    const internal = isInternal(clientIp(req));
    const actions = [];
    for (const [i, e] of arr.slice(0, 20).entries()) {
      if (!e || !EVENTS.has(e.e)) continue;
      const p = parseUA(ua, num(e.tp));
      const ent = { partitionKey: day, rowKey: `${hm}_${String(i).padStart(2, '0')}_${Math.floor(Math.random() * 1e8)}`,
        Ev: e.e, Vid: str(e.vid, 16), Sid: str(e.sid, 12), Browser: p.browser, OS: p.os, Device: p.device,
        Mode: str(e.m, 10), Stage: num(e.s), Coop: num(e.c), Val: num(e.v), Deaths: num(e.d), Ta: num(e.ta), Kind: str(e.k, 10), Internal: internal };
      if (e.e === 'visit') Object.assign(ent, { UA: ua, Scr: str(e.scr, 12), Dpr: Number(e.dpr) || 0, Lang: str(e.lang, 10), Pwa: !!e.pwa, Ref: str(e.ref, 60), Tz: num(e.tz) });
      actions.push(['create', ent]);
    }
    // 同じ日付（パーティション）は1回のバッチでまとめて書く
    if (actions.length) { try { await t.submitTransaction(actions); } catch { for (const a of actions) await t.createEntity(a[1]).catch(() => {}); } }
    return { status: 204 };
  }
});

// 集計：STATS_KEY を設定したときだけ有効。?days=7（最大31）
const safeEq = (a, b) => { a = String(a); b = String(b); if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; };
app.http('trolleyStats', {
  methods: ['GET'], authLevel: 'anonymous', route: 'trolley/stats',
  handler: async (req) => {
    const ng = limited(req, 'stats'); if (ng) return ng;
    const KEY = process.env.STATS_KEY || '';
    if (!KEY || !safeEq(req.query.get('key') || '', KEY)) return { status: 404 };
    const days = Math.min(31, Math.max(1, num(req.query.get('days') || 7)));
    const incInternal = req.query.get('internal') === '1';
    const t = await getLogTable();
    const dayList = []; for (let i = days - 1; i >= 0; i--) dayList.push(jst(new Date(Date.now() - i * 86400e3)).day);
    const S = { days: dayList, byDay: {}, browser: {}, os: {}, device: {}, hour: Array(24).fill(0), modes: {}, stages: {}, clears: {}, deaths: {}, pwa: 0, visits: 0, recent: [], internalVisits: 0, internalExcluded: !incInternal, excludeRules: EXCLUDE.length };
    const inc = (o, k, n = 1) => { o[k] = (o[k] || 0) + n; };
    const vids = new Set();
    for (const d of dayList) {
      const dv = new Set(); const row = { visits: 0, visitors: 0, starts: 0, clears: 0, endings: 0, rooms: 0 };
      const it = t.listEntities({ queryOptions: { filter: `PartitionKey eq '${d}'` } });
      let n = 0;
      for await (const e of it) {
        if (++n > 50000) break;
        if (e.Internal) { if (e.Ev === 'visit') S.internalVisits++; if (!incInternal) continue; }
        const h = Number(String(e.rowKey).slice(0, 2));
        if (e.Ev === 'visit') {
          row.visits++; S.visits++; dv.add(e.Vid); vids.add(e.Vid); inc(S.browser, e.Browser); inc(S.os, e.OS); inc(S.device, e.Device); if (h >= 0 && h < 24) S.hour[h]++; if (e.Pwa) S.pwa++;
          S.recent.push({ internal: !!e.Internal, t: d.slice(4, 6) + '/' + d.slice(6) + ' ' + String(e.rowKey).slice(0, 2) + ':' + String(e.rowKey).slice(2, 4), browser: e.Browser, os: e.OS, device: e.Device, scr: e.Scr, pwa: !!e.Pwa, ref: e.Ref || '', ua: e.UA || '' });
        } else if (e.Ev === 'start') { row.starts++; inc(S.modes, (e.Coop ? 'ふたり・' : '') + (e.Mode === 'story' ? 'ストーリー' : 'エンドレス')); if (e.Mode === 'story') inc(S.stages, e.Stage); }
        else if (e.Ev === 'clear') { row.clears++; if (e.Mode === 'story') inc(S.clears, e.Stage); }
        else if (e.Ev === 'over' && e.Kind) inc(S.deaths, e.Kind);
        else if (e.Ev === 'death') inc(S.deaths, e.Kind || '?');
        else if (e.Ev === 'ending') row.endings++;
        else if (e.Ev === 'room') row.rooms++;
      }
      row.visitors = dv.size; S.byDay[d] = row;
    }
    S.visitors = vids.size;
    S.recent = S.recent.slice(-50).reverse();
    return { jsonBody: S, headers: { 'Cache-Control': 'no-store' } };
  }
});
