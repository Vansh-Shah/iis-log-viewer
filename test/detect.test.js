// Run with: node --test
// Loads the real parser and detector out of index.html. All log lines are made up and are not working exploits.
'use strict';
const test = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path'), vm = require('node:vm');

const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8').replace(/\r\n/g, '\n');
const section = (from, to) => {
  const i = html.indexOf(from), j = html.indexOf(to, i);
  assert.ok(i >= 0 && j > i, 'section not found: ' + from);
  return html.slice(i, j);
};
const ctx = vm.createContext({});
vm.runInContext('const pad = n => String(n).padStart(2, "0");\n' + section('/* ---------- time zones ---------- */', '/* ---------- end time zones ---------- */') + 'let ipField = "c-ip"; let fieldNames = new Set();\n' +
  section('/* ---------- parsing ---------- */', '/* ---------- archive intake') +
  section('/* ---------- threat detection ---------- */', '/* ---------- end threat detection ---------- */') +
  section('/* ---------- browser and OS ---------- */', '/* ---------- end browser and OS ---------- */') +
  '\nglobalThis.run = (text, f) => { ipField = f || "c-ip"; const r = parseText(text, "t"); detectThreats(r); return r; }; globalThis.gaps = missingFields; globalThis.ua = parseUa; globalThis.zone = {offsetAt, wallToTs, offsetLabel};', ctx);

const FIELDS = '#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken X-Forwarded-For';
const line = ({t = '10:00:00', sip = '10.0.0.5', m = 'GET', uri = '/', q = '-', ip = '203.0.113.9', st = 200, w = 0, xff = '-'}) =>
  `2026-12-09 ${t} ${sip} ${m} ${uri} ${q} 443 - ${ip} test - ${st} 0 ${w} 12 ${xff}`;
const hits = (lines, f) => [...ctx.run([FIELDS, ...lines.map(line)].join('\n'), f).map(r => (r.hits || []).join())];

test('NemesIIS: web admin page reached through WinSxS or multi-dot traversal', () => {
  assert.deepEqual(hits([
    {uri: '/.../.../Windows/WinSxS/x_aspnet_webadmin_y/default.aspx', st: 404},
    {uri: '/%2e%2e%2e/aspnet_webadmin_y/default.aspx', st: 200},
    {uri: '/%252e%252e%252e/ASPNET_WebAdmin_y/default.aspx', st: 500},
  ]), ['nemesis', 'nemesis', 'nemesis']);
});

test('NemesIIS: compiler breakout plus traversal, in several encodings', () => {
  for (const uri of ['/a%22,1)%0ab/..%20/c', '/a%E2%80%9C,1)%E2%80%A8b/.../c', '/a%u201c%2c1%29%u2028b/..%5cc/..%5c', '/a%2522,1)%250ab/../c'])
    assert.deepEqual(hits([{uri}]), ['nemesis'], uri);
});

test('NemesIIS: injected VB wrapper counts in the path, not in an ordinary search query', () => {
  assert.deepEqual(hits([{uri: '/x+Shared+Sub+New+y'}, {uri: '/search', q: 'q=Shared+Sub+New'}]), ['nemesis', '']);
});

test('harmless lookalikes are not flagged', () => {
  assert.deepEqual(hits([
    {uri: '/docs/a,b(1)/page.aspx', q: 'title=%22Hello,+world%22+(new)'}, {uri: '/~12/home'}, {uri: '/(S(abc))/Login.aspx'},
    {uri: '/a/../b.css'}, {uri: '/100%/x%zz'}, {uri: '/video.mp4', st: 206}, {uri: '/o_reports2026.txt'},
  ]), ['', '', '', '', '', '', '']);
});

test('CVE-2026-105519: access bypass, whole and partial shape', () => {
  assert.deepEqual(hits([
    {uri: '/app/(X(A))/secret/h.ashx/x/..', q: '\\..\\x\\WebResource.axd?id=7'},
    {uri: '/app/%28x%28A%29%29/secret/h.ashx/%2e%2e', q: 'a=1'},
    {uri: '/app/secret/h.ashx/..', q: '\\..\\x'},            // token not logged
    {uri: '/app/secret/h.ashx', q: '%5c..%5cx%5cWebResource.axd?id=7'},   // path tidied too
  ]), ['bypass', 'bypass', 'bypassMaybe', 'bypassMaybe']);
  assert.deepEqual(hits([
    {uri: '/app/(S(abc123))/home.aspx', q: 'id=7'},         // ordinary cookieless session
    {uri: '/WebResource.axd', q: 'd=abc&t=1'},
    {uri: '/app/(X(1))/WebResource.axd', q: 'd=abc'},
    {uri: '/files/..', q: 'a=1'},
    {uri: '/view', q: 'path=/../x'},
    {uri: '/app/(X(A))/h.ashx/..'},                          // no query, so not this flaw
  ]), ['', '', '', '', '', '']);
});

test('output file read is medium alone, high when the same server also saw an attempt', () => {
  assert.deepEqual(hits([{uri: '/x/o_ab12cd.txt'}]), ['read']);
  assert.deepEqual(hits([
    {uri: '/.../WinSxS/aspnet_webadmin/default.aspx'}, {uri: '/x/o_ab12cd.txt', ip: '198.51.100.7'}, {uri: '/x/o_ab12cd.txt', sip: '10.0.0.6'},
  ]), ['nemesis', 'readHigh', 'read']);
});

test('IIS2Bleed likely: 404/0 short name within 30 s either side of 206/998', () => {
  const short = {uri: '/WEB~1.CON', st: 404, w: 0}, part = {uri: '/a.js', st: 206, w: 998};
  assert.deepEqual(hits([{...short, t: '10:00:00'}, {...part, t: '10:00:30'}]), ['bleed', 'bleed']);
  assert.deepEqual(hits([{...part, t: '10:00:00'}, {...short, t: '10:00:05'}]), ['bleed', 'bleed']);
  assert.deepEqual(hits([{...short, t: '10:00:00'}, {...part, t: '10:00:31'}]), ['bleedMaybe', 'bleedMaybe']);
  assert.deepEqual(hits([short, {...part, ip: '198.51.100.7'}]), ['scan', '']);
});

test('IIS2Bleed possible and short-name scanning', () => {
  const short = {uri: '/WEB~1.CON', st: 404, w: 2};
  assert.deepEqual(hits([{...short, t: '10:00:00'}, {uri: '/a.js', st: 206, t: '10:05:00'}]), ['bleedMaybe', 'bleedMaybe']);
  assert.deepEqual(hits([{uri: '/a.js', st: 206, t: '09:00:00'}, short]), ['', 'scan']);
  assert.deepEqual(hits([{...short, st: 200}]), ['']);
});

test('a forged X-Forwarded-For does not break the likely match', () => {
  assert.deepEqual(hits([
    {uri: '/WEB~1.CON', st: 404, w: 0, xff: '192.0.2.1'}, {uri: '/a.js', st: 206, w: 998, xff: '192.0.2.2'},
  ], 'x-forwarded-for'), ['bleed', 'bleed']);
});

test('reports log fields the rules need but the file lacks', () => {
  const r = ctx.run('#Fields: date time c-ip cs-uri-stem sc-status\n2026-12-09 10:00:00 203.0.113.9 / 200');
  assert.deepEqual([...ctx.gaps(r)], ['cs-uri-query', 'sc-win32-status']);
});

test('hostile long URLs and large logs stay fast', () => {
  const long = Array.from({length: 300}, () => ({uri: '/' + '%22,)'.repeat(3000) + '/..'}));
  const many = Array.from({length: 40000}, (_, i) => i % 2 ? {uri: '/WEB~1.CON', st: 404} : {uri: '/a.js', st: 206, w: 998});
  const t = Date.now(); hits(long); hits(many);
  assert.ok(Date.now() - t < 5000, 'took ' + (Date.now() - t) + ' ms');
});

test('browser and OS from the user agent', () => {
  const W = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36';
  const ios = (v, rest) => `Mozilla/5.0 (iPhone; CPU iPhone OS ${v} like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) ${rest}`;
  for (const [ua, browser, os] of [
    [W, 'Chrome 142', 'Windows 10/11'],
    [W + ' Edg/141.0.0.0', 'Edge 141', 'Windows 10/11'],
    [W + ' OPR/120.0.0.0', 'Opera 120', 'Windows 10/11'],
    ['Mozilla/5.0 (Windows NT 6.1; Win64; x64; rv:115.0) Gecko/20100101 Firefox/115.0', 'Firefox 115', 'Windows 7'],
    ['Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.1; Trident/7.0)', 'Internet Explorer 11', 'Windows 7'],
    ['Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15', 'Safari 18.5', 'macOS'],
    ['Mozilla/5.0 (Macintosh; Intel Mac OS X 10_13_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/13.1 Safari/605.1.15', 'Safari 13.1', 'macOS 10.13'],
    [ios('17_4_1', 'Version/17.4.1 Mobile/15E148 Safari/604.1'), 'Safari 17.4', 'iOS 17.4'],
    [ios('18_6', 'Version/26.1 Mobile/15E148 Safari/604.1'), 'Safari 26.1', 'iOS 26.1'],
    [ios('17_0', 'CriOS/142.0.0.0 Mobile/15E148 Safari/604.1'), 'Chrome 142', 'iOS 17'],
    ['Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Mobile Safari/537.36', 'Chrome 142', 'Android'],
    ['Mozilla/5.0 (Linux; Android 14; SM-S921B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/28.0 Chrome/130.0.0.0 Mobile Safari/537.36', 'Samsung Internet 28', 'Android 14'],
    ['Mozilla/5.0 (Linux; Android 12; CUBOT X50) AppleWebKit/537.36 Chrome/130.0.0.0 Mobile Safari/537.36', 'Chrome 130', 'Android 12'],
    ['Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36', 'Chrome 142', 'ChromeOS'],
    ['Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)', 'Googlebot 2.1', ''],
    ['python-requests/2.32.3', 'python-requests 2.32', ''], ['curl/8.9.1', 'curl 8.9', ''], ['', '', ''], ['something odd', '', ''],
  ]) assert.deepEqual({...ctx.ua(ua)}, {browser, os}, ua);
});

test('hostile user agents stay fast', () => {
  const t = Date.now();
  for (const x of ['a', 'bo', 'iPhone ', 'Version/1 ', 'Edg/1', '-.'])for (let i = 0; i < 200; i++) ctx.ua(x.repeat(5000));
  assert.ok(Date.now() - t < 2000, 'took ' + (Date.now() - t) + ' ms');
});

test('time zones, including daylight saving changes', () => {
  const {offsetAt, wallToTs, offsetLabel} = ctx.zone, U = Date.UTC, S = 'Australia/Sydney';
  assert.equal(offsetAt('UTC', 0), 0);
  assert.equal(offsetLabel(S, U(2026, 11, 9)), 'UTC+11');
  assert.equal(offsetLabel(S, U(2026, 6, 9)), 'UTC+10');
  assert.equal(offsetLabel('Asia/Kolkata', U(2026, 0, 1)), 'UTC+5:30');
  assert.equal(offsetLabel('America/New_York', U(2026, 0, 1)), 'UTC-5');
  // Sydney clocks go from 01:59:59 to 03:00 on 4 October 2026, which is 16:00 UTC the day before
  assert.equal(wallToTs(S, U(2026, 9, 4, 1, 59, 59)), U(2026, 9, 3, 15, 59, 59));
  assert.equal(wallToTs(S, U(2026, 9, 4, 3, 0, 0)), U(2026, 9, 3, 16, 0, 0));
  for (const z of [S, 'America/New_York', 'Asia/Kathmandu'])
    for (let t = U(2026, 0, 1); t < U(2027, 0, 1); t += 86400000 * 3 + 12345000) assert.equal(wallToTs(z, t + offsetAt(z, t)), t, z);
});

test('large logs: reading in pieces gives the same totals', async () => {
  const c = vm.createContext({Blob, performance, td: new TextDecoder()});
  vm.runInContext('let ipField = "c-ip", fieldNames = new Set(); const isLogin = r => r.method === "POST", loginOk = r => r.status === "302", bytesOf = async b => new Uint8Array(await b.arrayBuffer());'
    + section('/* ---------- parsing ---------- */', '/* ---------- archive intake') + section('/* ---------- large logs ---------- */', '/* ---------- end large logs ---------- */')
    + section('/* ---------- threat detection ---------- */', '/* ---------- end threat detection ---------- */') + section('/* ---------- browser and OS ---------- */', '/* ---------- end browser and OS ---------- */')
    + `globalThis.read = async (text, size) => {
        CHUNK = size; big = newBig(); let head = null, all = '', hits = 0; const c = {}, blob = new Blob([text]);
        await eachChunk(blob, 0, blob.size, t => { all += t; eachHit(t, head, ['caf\u00e9/1', 'post'], () => hits++); head = eachLine(t, head, (line, m, at, h) => countRow(big, parseLine(line, m, 'f'), line, c, at, h)); });
        return {all, hits, starts: await Promise.all([0, 1, 90, 1e9].map(p => lineStart(blob, p))), n: big.n, logins: big.logins, kept: big.kept.length, ip: bigAggs('ip'), uri: bigAggs('uri')};
      }; globalThis.slots = ms => slotMs(slotOf(ms));`, c);
  const lines = ['#Fields: date time s-ip cs-method cs-uri-stem c-ip sc-status time-taken'];
  for (let i = 0; i < 300; i++) lines.push(`2026-12-09 08:00:${String(i % 60).padStart(2, '0')} 10.0.0.5 ${i % 10 ? 'GET' : 'POST'} /caf\u00e9/${i % 7} 192.0.2.${i % 3} ${i % 50 ? 200 : 500} ${i * 10}`);
  lines.push('2026-12-09 08:01:00 10.0.0.5 GET /WEB~1.CON 192.0.2.9 404 5');
  const text = lines.join('\r\n');   // no line break at the end
  for (const size of [40, 333, 1e6]){   // 40 bytes is shorter than a line
    const r = await c.read(text, size);
    assert.equal(r.all, text);
    assert.deepEqual([r.n, r.logins, r.kept], [301, 30, 1]);
    assert.equal(r.hits, lines.filter(l => /POST \/caf\u00e9\/1/.test(l)).length);
    const first = lines[0].length + 2, bytes = Buffer.byteLength(text);
    assert.deepEqual([...r.starts], [0, first, first + Buffer.byteLength(lines[1]) + 2, bytes]);
    assert.equal(r.ip.find(a => a.key === '192.0.2.0').count, 100);
    assert.equal(r.uri.find(a => a.key === '/caf\u00e9/1').count, 43);
  }
  for (const ms of [0, 1, 15, 16, 99, 1234, 30000, 4e9]) assert.ok(Math.abs(c.slots(ms) - ms) <= Math.max(1, ms * 0.05), ms);
});
