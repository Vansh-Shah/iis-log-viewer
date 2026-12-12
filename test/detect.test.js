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
vm.runInContext('let ipField = "c-ip"; let fieldNames = new Set();\n' +
  section('/* ---------- parsing ---------- */', '/* ---------- archive intake') +
  section('/* ---------- threat detection ---------- */', '/* ---------- end threat detection ---------- */') +
  '\nglobalThis.run = (text, f) => { ipField = f || "c-ip"; const r = parseText(text, "t"); detectThreats(r); return r; }; globalThis.gaps = missingFields;', ctx);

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
