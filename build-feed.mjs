// Builds feed/feed.json and feed/domains.bin from public threat feeds.
// Runs on GitHub Actions (see .github/workflows/update.yml). Needs Node 20+ and no packages.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';

const RAW = 'https://raw.githubusercontent.com';
const PD = `${RAW}/mitchellkrogza/Phishing.Database/master`;
const rules = JSON.parse(readFileSync('rules.json', 'utf8'));

async function get(url) {
  for (let i = 0; i < 3; i++) {
    try {
      const r = await fetch(url, { signal: AbortSignal.timeout(120000) });
      if (r.ok) return await r.text();
      if (r.status === 404) break;
    } catch {}
    await new Promise(s => setTimeout(s, 3000 * (i + 1)));
  }
  throw new Error('cannot read ' + url);
}

// The project splits its lists into numbered parts, so read until one is missing.
async function parts(name) {
  let out = '';
  for (let i = 1; i < 30; i++) {
    try { out += '\n' + await get(`${PD}/${name}/${name}${i}.txt`); }
    catch (e) { if (i === 1) throw e; break; }
  }
  return out;
}

const shared = new Set([...rules.sharedHosting, ...rules.freeHosting]), trusted = new Set([...rules.trusted, ...rules.ugc]);
const under = (h, set) => { for (;;) { if (set.has(h)) return true; const d = h.indexOf('.'); if (d < 0) return false; h = h.slice(d + 1); } };
const NAME = /^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,23}$/;

function domains(text) {
  const out = new Set();
  for (let l of text.split('\n')) {
    l = l.trim().toLowerCase();
    if (!l || l[0] === '#' || l[0] === '!') continue;
    l = l.split(/\s+/).pop().replace(/^www\./, '');
    if (NAME.test(l) && !shared.has(l) && !rules.shorteners.includes(l) && !under(l, trusted)) out.add(l);
  }
  return out;
}

// Very popular sites that sometimes end up on threat lists by mistake
try {
  for (const s of JSON.parse(await get(`${RAW}/Kikobeats/top-sites/master/top-sites.json`)))
    trusted.add(String(s.rootDomain).toLowerCase().replace(/^www\./, ''));
} catch (e) { console.log('popular sites list', e.message); }
// Hosting services stay checkable by their full sub-domain
for (const s of [...rules.sharedHosting, ...rules.freeHosting, ...rules.shorteners]) trusted.delete(s);

const sources = [
  ['Phishing.Database (active)', () => parts('phishing-domains-ACTIVE'), 100000],
  ['HaGeZi Threat Intelligence (medium)', () => get(`${RAW}/hagezi/dns-blocklists/main/wildcard/tif.medium-onlydomains.txt`), 50000],
  ['Block List Project (phishing)', () => get(`${RAW}/blocklistproject/Lists/master/phishing.txt`), 50000],
];

const all = new Set(), report = [];
for (const [name, load, min] of sources) {
  try {
    const d = domains(await load());
    if (d.size < min) throw new Error(`only ${d.size} domains`);
    for (const x of d) all.add(x);
    report.push({ name, count: d.size, ok: true });
  } catch (e) { report.push({ name, count: 0, ok: false, error: String(e.message) }); }
}
console.log(report);
if (!report[0].ok && !report[1].ok) throw new Error('main sources failed, keeping the previous feed');

for (const n of ['phishing-domains-NEW-today', 'phishing-domains-NEW-last-hour'])
  try { for (const x of domains(await parts(n))) all.add(x); } catch (e) { console.log(n, e.message); }

// Known spyware: package names and signing certificates from the Echap project (CC BY 4.0)
const spyware = { packages: {}, certs: {} };
try {
  const SI = `${RAW}/AssoEchap/stalkerware-indicators/master`;
  let name = '', key = '';
  for (const l of (await get(`${SI}/ioc.yaml`)).split('\n')) {
    let m;
    if ((m = /^- name: *(.+)$/.exec(l))) { name = m[1].replace(/^["']|["']$/g, '').trim(); key = ''; }
    else if ((m = /^  (\w+):/.exec(l))) key = m[1];
    else if ((m = /^ +- +["']?([^"'#]+?)["']? *(#.*)?$/.exec(l))) {
      if (key === 'packages' && /^[\w.]+$/.test(m[1])) spyware.packages[m[1]] = name;
      // The public Android test key signs many harmless apps
      if (key === 'certificates' && /^[0-9A-Fa-f]{40}$/.test(m[1]) && !/^61ED377E85D386A8DFEE6B864BD85B0BFAA5AF81$/i.test(m[1])) spyware.certs[m[1].toUpperCase()] = name;
    }
  }
  for (const x of domains(await get(`${SI}/generated/hosts`))) all.add(x);
  if (Object.keys(spyware.packages).length < 100) throw new Error('spyware list too small');
  report.push({ name: 'Echap stalkerware indicators', count: Object.keys(spyware.packages).length, ok: true });
} catch (e) {
  console.log('spyware list', e.message);
  if (existsSync('feed/feed.json')) Object.assign(spyware, JSON.parse(readFileSync('feed/feed.json', 'utf8')).spyware);
}

mkdirSync('feed', { recursive: true });
const key = d => createHash('sha256').update(d).digest('hex').slice(0, 12);
const keys = [...new Set([...all].map(key))].sort();
const bin = Buffer.from(keys.join(''), 'hex');
const sha = createHash('sha256').update(bin).digest('hex');
const now = new Date().toISOString();

// The big file changes at most every 12 hours, to save mobile data. New domains arrive through "fresh".
let db = { file: 'domains.bin', sha256: sha, count: keys.length, built: now };
if (existsSync('feed/feed.json') && existsSync('feed/domains.bin')) {
  const old = JSON.parse(readFileSync('feed/feed.json', 'utf8'));
  const oldOk = createHash('sha256').update(readFileSync('feed/domains.bin')).digest('hex') === old.db?.sha256;
  if (oldOk && Date.now() - Date.parse(old.db.built) < 11.5 * 3600e3) db = old.db;
}
let fresh = [];
if (db.built === now) writeFileSync('feed/domains.bin', bin);
else {
  // Everything that was added since the big file was built
  const hex = readFileSync('feed/domains.bin').toString('hex'), have = new Set();
  for (let i = 0; i < hex.length; i += 12) have.add(hex.slice(i, i + 12));
  fresh = [...all].filter(d => !have.has(key(d))).slice(0, 8000);
}
writeFileSync('feed/feed.json', JSON.stringify({ schema: 1, updated: now, sources: report, db, fresh, spyware, rules }));
console.log(`domains ${db.count}, fresh ${fresh.length}`);
