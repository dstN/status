// Fragt jede Seite aus der Liste ab, hängt das Ergebnis an den Verlauf und schreibt ihn verschlüsselt nach <ausgabe>/data.json.
// Aufruf: node scripts/pruefen.mjs <domains.txt> <ausgabe>, mit STATUS_PASSWORD, PREV_URL (die data.json der laufenden Seite)
// und PREV_FILE (die Sicherung aus dem Actions-Cache). Ohne lesbaren Verlauf bricht der Lauf ab, außer mit NEU_BEGINNEN=ja.
// Die Logs eines öffentlichen Repositories kann jeder lesen: Hier wird kein Host ausgegeben, nur Zahlen.
import { readFile, mkdir, writeFile } from 'node:fs/promises';
import { webcrypto as crypto } from 'node:crypto';
import tls from 'node:tls';
import net from 'node:net';

// Node gibt jedem Verbindungsversuch nur 250 ms, bevor es die nächste Adresse probiert (Auswahl zwischen IPv6 und
// IPv4). Von einem Runner, der weit weg steht, dauert der Aufbau länger; dann scheiterte jede Abfrage nach 250 ms mit
// ETIMEDOUT, und der Lauf meldete alle Seiten als ausgefallen (ab dem 11. Dezember 2026 mehrmals am Tag).
net.setDefaultAutoSelectFamilyAttemptTimeout(5000);

const ITER = 600000; // PBKDF2-SHA256, Empfehlung von OWASP
const WARNTAGE = 21; // Zertifikate, die früher ablaufen, mahnt der Lauf an, einmal pro Woche
const RECENT = 144; // letzte 24 Stunden bei einem Lauf alle 10 Minuten
const TAGE = 366; // Tagesbilanz je Seite, für die Balken über 30 Tage, 90 Tage und 12 Monate

const [liste, ausgabe] = process.argv.slice(2);
const passwort = process.env.STATUS_PASSWORD;
if (!liste || !ausgabe || !passwort) {
  console.error('Aufruf: node scripts/pruefen.mjs <domains.txt> <ausgabe>, STATUS_PASSWORD muss gesetzt sein.');
  process.exit(2);
}

const b64 = (buf) => Buffer.from(buf).toString('base64');
const unb64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));

async function schluessel(salt) {
  const roh = await crypto.subtle.importKey('raw', new TextEncoder().encode(passwort.normalize('NFC')), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ITER },
    roh,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

// Einen verschlüsselten Stand öffnen. null, wenn er nicht zu diesem Passwort oder Format passt.
async function oeffnen(env) {
  try {
    if (env?.v !== 1 || env.iter !== ITER) return null;
    const salt = unb64(env.salt);
    const key = await schluessel(salt);
    const klar = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(env.iv) }, key, unb64(env.ct));
    return { salt, key, state: JSON.parse(new TextDecoder().decode(klar)) };
  } catch {
    return null;
  }
}

// Der Stand der laufenden Seite. Drei Versuche: Ein Aussetzer von Pages hat am 13. Dezember 2026 den ganzen Verlauf
// gekostet, weil ein einziger fehlgeschlagener Abruf als „es gibt noch keinen Verlauf“ galt.
async function vonSeite(url) {
  if (!url) return null;
  for (let versuch = 0; versuch < 3; versuch++) {
    if (versuch) await new Promise((ok) => setTimeout(ok, 5000));
    try {
      // Pages liefert Dateien mit max-age=600; der Parameter holt den Stand des letzten Deploys.
      const res = await fetch(`${url}?t=${Date.now()}`, { signal: AbortSignal.timeout(15000), cache: 'no-store' });
      if (res.ok) return await oeffnen(await res.json());
    } catch {
      // nächster Versuch
    }
  }
  return null;
}

// Die Sicherung aus dem Actions-Cache: der Stand, den der letzte Lauf geschrieben hat, auch wenn Pages ihn nie
// ausgeliefert hat.
async function vonDatei(pfad) {
  if (!pfad) return null;
  try {
    return await oeffnen(JSON.parse(await readFile(pfad, 'utf8')));
  } catch {
    return null;
  }
}

// Von beiden Quellen gilt die neuere. Hängt Pages und liefert einen alten Stand, läuft der Verlauf über die Sicherung
// weiter; fehlt die Sicherung (Cache geleert), trägt ihn die Seite.
function neuerer(a, b) {
  if (!a) return b;
  if (!b) return a;
  return (b.state?.updated ?? 0) > (a.state?.updated ?? 0) ? b : a;
}

async function bisher() {
  const [seite, datei] = await Promise.all([vonSeite(process.env.PREV_URL), vonDatei(process.env.PREV_FILE)]);
  console.log(`Verlauf lesbar: Seite ${seite ? 'ja' : 'nein'}, Sicherung ${datei ? 'ja' : 'nein'}.`);
  return neuerer(seite, datei);
}

async function frage(host) {
  const start = Date.now();
  try {
    // Wie uptime.yml in netcup-deploy: keine Weiterleitung folgen, eine 301 zählt als Antwort.
    const res = await fetch(`https://${host}/`, {
      redirect: 'manual',
      signal: AbortSignal.timeout(15000),
      headers: { 'user-agent': 'dstN-status' },
    });
    await res.body?.cancel();
    return { code: res.status, ms: Date.now() - start };
  } catch (e) {
    // Der Grund nur fürs Log (ECONNREFUSED, ETIMEDOUT, ...), nicht für den Verlauf.
    return { code: 0, ms: Date.now() - start, grund: e?.cause?.code ?? e?.cause?.name ?? e?.name ?? 'unbekannt' };
  }
}

// Das Ablaufdatum des Zertifikats, von außen gelesen; null, wenn keines zu lesen war. Geprüft wird es hier nicht,
// das macht frage(): Ein abgelaufenes oder falsches Zertifikat ist dort keine Antwort, also ein Ausfall.
function zertifikat(host) {
  return new Promise((fertig) => {
    const sock = tls.connect({ host, port: 443, servername: host, rejectUnauthorized: false, timeout: 15000 });
    const ende = (wert) => { sock.destroy(); fertig(wert); };
    sock.once('secureConnect', () => {
      const bis = Date.parse(sock.getPeerCertificate()?.valid_to ?? '');
      ende(Number.isNaN(bis) ? null : Math.floor(bis / 1000));
    });
    sock.once('timeout', () => ende(null));
    sock.once('error', () => ende(null));
  });
}

// 000 und 5xx sind ein Ausfall; 401 und 403 nicht, weil Vorschauen hinter einem Passwort liegen.
const unten = (code) => code === 0 || code >= 500;

async function pruefe(host) {
  const zert = zertifikat(host);
  let r = await frage(host);
  if (unten(r.code)) {
    // Der zweite Versuch deckt eine 500 oder ein Timeout ab, während Passenger eine schlafende App startet.
    await new Promise((ok) => setTimeout(ok, 10000));
    r = await frage(host);
  }
  return { ...r, zert: await zert };
}

const hosts = (await readFile(liste, 'utf8'))
  .split('\n')
  .map((z) => z.replace(/\r$/, '').trim())
  .filter((z) => z && !z.startsWith('#'));

const alt = await bisher();
if (!alt && process.env.NEU_BEGINNEN !== 'ja') {
  // Nie stillschweigend neu beginnen: Der neue, leere Stand würde den alten überschreiben, sobald er wieder lesbar wäre.
  console.error('::error::Kein lesbarer Verlauf (weder Seite noch Sicherung). Nichts veröffentlicht. Für einen Neuanfang (erster Lauf, neues Passwort): „Run workflow“ mit „Verlauf neu beginnen“.');
  process.exit(3);
}
const salt = alt?.salt ?? crypto.getRandomValues(new Uint8Array(16));
const key = alt?.key ?? (await schluessel(salt));
const state = alt?.state ?? { sites: {} };
console.log(alt ? 'Verlauf übernommen.' : 'Kein lesbarer Verlauf, beginne auf Wunsch neu.');

const jetzt = Math.floor(Date.now() / 1000);
const tag = new Date(jetzt * 1000).toISOString().slice(0, 10);
const grenze = new Date((jetzt - TAGE * 86400) * 1000).toISOString().slice(0, 10);

// Höchstens GLEICHZEITIG Seiten auf einmal. Alle auf einmal hieß 56 neue Verbindungen in einem Augenblick von einer
// Adresse zum selben Server (je Seite die Abfrage und das Zertifikat).
const GLEICHZEITIG = 4;
async function alle(liste, arbeit) {
  const aus = new Array(liste.length);
  let naechster = 0;
  await Promise.all(Array.from({ length: Math.min(GLEICHZEITIG, liste.length) }, async () => {
    while (naechster < liste.length) {
      const i = naechster++;
      aus[i] = await arbeit(liste[i]);
    }
  }));
  return aus;
}
const ergebnisse = await alle(hosts, pruefe);

// Kommt von keiner einzigen Seite eine Antwort, ist von hier aus nicht zu unterscheiden, ob der Server weg ist oder
// nur dieser Runner ihn nicht erreicht. Das Zweite kam im Dezember 2026 mehrmals am Tag vor (ETIMEDOUT von allen
// Seiten, während der Server von anderswo durchgehend antwortete und derselbe Runner netcup.de erreichte). Ein solcher
// Lauf wird darum nicht gewertet: kein Eintrag im Verlauf, keine Mail. Der Workflow startet dann sofort einen zweiten
// Lauf von einem Runner in einem anderen Netz (ZWEITE_SICHT=ja); sieht auch der nichts, zählt es als Ausfall.
const stumm = hosts.length >= 3 && ergebnisse.every((r) => r.code === 0);
const ungewertet = stumm && process.env.ZWEITE_SICHT !== 'ja';

const sites = {};
hosts.forEach((host, i) => {
  if (ungewertet) {
    if (state.sites[host]) sites[host] = state.sites[host];
    return;
  }
  const { code, ms, zert } = ergebnisse[i];
  const ok = !unten(code);
  const s = state.sites[host] ?? { recent: [], days: {} };
  s.recent.push([jetzt, code, ms]);
  s.recent = s.recent.slice(-RECENT);
  const d = s.days[tag] ?? [0, 0];
  s.days[tag] = [d[0] + (ok ? 1 : 0), d[1] + 1];
  for (const t of Object.keys(s.days)) if (t < grenze) delete s.days[t];
  if (!ok && (s.downSince == null)) s.downSince = jetzt;
  if (ok) delete s.downSince;
  // Ein Lauf ohne lesbares Zertifikat behält das letzte bekannte Datum.
  if (zert) s.cert = zert;
  if (s.cert && s.cert - jetzt < WARNTAGE * 86400) {
    if (!s.certAlert || jetzt - s.certAlert >= 7 * 86400) s.certAlert = jetzt;
  } else {
    delete s.certAlert;
  }
  sites[host] = s; // Hosts, die aus der Liste verschwunden sind, fallen so heraus.
});

const klar = new TextEncoder().encode(JSON.stringify({
  // Ein nicht gewerteter Lauf lässt den Zeitpunkt der letzten Prüfung stehen: Die Seite zeigt, wann zuletzt geprüft wurde.
  updated: ungewertet ? (state.updated ?? jetzt) : jetzt,
  sites,
  stumm: stumm ? (state.stumm ?? 0) + 1 : 0,
}));
const iv = crypto.getRandomValues(new Uint8Array(12));
const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, klar);

await mkdir(ausgabe, { recursive: true });
await writeFile(`${ausgabe}/data.json`, JSON.stringify({ v: 1, iter: ITER, salt: b64(salt), iv: b64(iv), ct: b64(ct) }));

const down = ergebnisse.filter((r) => unten(r.code)).length;
console.log(`${hosts.length} Seiten geprüft, ${hosts.length - down} erreichbar, ${down} nicht.`);
// Welche Antworten es waren, ohne Hosts: Sieht ein Lauf alle Seiten unten, zeigt das, ob der Server 502/503 gab
// (Neustart des Webservers) oder gar keine Antwort kam (000: Netz des Runners oder eine Sperre).
const codes = {};
for (const r of ergebnisse) codes[r.code] = (codes[r.code] ?? 0) + 1;
console.log('Antworten: ' + Object.entries(codes).map(([c, n]) => `${String(c).padStart(3, '0')}×${n}`).join(', '));
const gruende = {};
for (const r of ergebnisse) if (r.grund) gruende[r.grund] = (gruende[r.grund] ?? 0) + 1;
if (Object.keys(gruende).length) {
  const dauer = ergebnisse.filter((r) => r.grund).map((r) => r.ms);
  console.log('Ohne Antwort: ' + Object.entries(gruende).map(([g, n]) => `${g}×${n}`).join(', ')
    + `, nach ${Math.min(...dauer)} bis ${Math.max(...dauer)} ms`);
}

// Neu ausgefallen heißt: in diesem Lauf zum ersten Mal unten. Nur dann schlägt der Workflow fehl und GitHub mailt,
// einmal je Ausfall statt alle zehn Minuten.
// Genauso bei Zertifikaten unter WARNTAGE: einmal, dann jede Woche wieder, bis es erneuert ist.
// Gegenprobe, wenn keine Seite antwortet: Erreicht dieser Runner andere Ziele, und unter welcher Adresse ist er
// unterwegs? Das trennt „der Server ist weg“ von „dieser Runner kommt nicht hin“. Die Adresse eines GitHub-Runners
// ist kein Geheimnis; Hosts aus der Liste stehen weiter nicht im Log.
if (stumm) {
  const probe = async (url) => {
    const start = Date.now();
    try {
      const res = await fetch(url, { redirect: 'manual', signal: AbortSignal.timeout(10000) });
      const text = url.includes('checkip') ? (await res.text()).trim() : '';
      await res.body?.cancel().catch(() => {});
      return `${res.status} nach ${Date.now() - start} ms${text ? ' (' + text + ')' : ''}`;
    } catch (e) {
      return `${e?.cause?.code ?? e?.name ?? 'Fehler'} nach ${Date.now() - start} ms`;
    }
  };
  console.log('Gegenprobe: netcup.de ' + await probe('https://www.netcup.de/') + '; hetzner.com ' + await probe('https://www.hetzner.com/')
    + '; Adresse des Runners ' + await probe('https://checkip.amazonaws.com/'));
}
if (ungewertet) console.log('Von keiner Seite eine Antwort: nicht gewertet, ein zweiter Runner sieht nach.');
const neu = ungewertet ? 0 : Object.values(sites).filter((s) => s.downSince === jetzt).length;
const zert = ungewertet ? 0 : Object.values(sites).filter((s) => s.certAlert === jetzt).length;
console.log(`${Object.values(sites).filter((s) => !s.cert).length} Zertifikate nicht lesbar.`);
if (process.env.GITHUB_OUTPUT) await writeFile(process.env.GITHUB_OUTPUT, `neu=${neu}\nzert=${zert}\nstumm=${ungewertet ? 1 : 0}\n`, { flag: 'a' });
