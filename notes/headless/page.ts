import type { PeerStatus } from '../src/sync/peer';
import type { Conflict } from '../src/sync/engine';
import type { FileStat } from '../src/sync/store';

interface View {
  german: boolean;
  name: string;
  id: string;
  status: PeerStatus;
  files: FileStat[];
  open: string | null;
  text: string | null;
  log: string[];
  conflicts: Conflict[];
}

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

// Alpine's Node ships without full ICU, so toLocaleString would print English anyway.
const grouped = (n: number, sep: string) => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, sep);
const clock = (t: number) => new Date(t).toTimeString().slice(0, 8);

const words = {
  en: {
    online: 'connected', offline: 'offline', devices: 'Devices online', none: 'none', files: 'Files', newNote: 'New note',
    path: 'Path, e.g. Folder/Note.md', save: 'Save', remove: 'Delete', syncNow: 'Sync now', conflicts: 'Conflicts', log: 'Log',
    pick: 'Pick a file on the left to read or change it.', binary: 'This file is not text.', kept: 'kept in place', copy: 'other version in',
    lastSync: 'last sync', never: 'not yet',
  },
  de: {
    online: 'verbunden', offline: 'offline', devices: 'Geräte online', none: 'keine', files: 'Dateien', newNote: 'Neue Notiz',
    path: 'Pfad, z. B. Ordner/Notiz.md', save: 'Speichern', remove: 'Löschen', syncNow: 'Jetzt abgleichen', conflicts: 'Konflikte', log: 'Protokoll',
    pick: 'Wähl links eine Datei, um sie zu lesen oder zu ändern.', binary: 'Diese Datei ist kein Text.', kept: 'bleibt an Ort und Stelle', copy: 'andere Fassung in',
    lastSync: 'letzter Abgleich', never: 'noch keiner',
  },
};

export function page(v: View): string {
  const w = v.german ? words.de : words.en;
  const s = v.status;
  const file = (f: FileStat) =>
    `<li${f.path === v.open ? ' class="on"' : ''}><a href="/?open=${encodeURIComponent(f.path)}">${esc(f.path)}</a><span>${grouped(f.size, v.german ? '.' : ',')} B</span></li>`;
  const editor = !v.open
    ? `<p class="muted">${w.pick}</p>`
    : v.text === null || /�/.test(v.text)
      ? `<h2>${esc(v.open)}</h2><p class="muted">${w.binary}</p>`
      : `<form method="post" action="/save" class="editor">
          <h2>${esc(v.open)}</h2>
          <input type="hidden" name="path" value="${esc(v.open)}">
          <textarea name="text" spellcheck="false">${esc(v.text)}</textarea>
          <div class="row"><button>${w.save}</button><button name="delete" value="1" class="quiet">${w.remove}</button></div>
        </form>`;
  return `<!doctype html>
<html lang="${v.german ? 'de' : 'en'}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(v.name)} · ParleyPort</title>
<style>
:root { color-scheme: light dark; --bg: #f6f4ef; --card: #fff; --ink: #1f1d1a; --muted: #6d675e; --line: #e2ddd3; --accent: #8a5a1f; --ok: #2f7a3e; --warn: #a33a2b; }
@media (prefers-color-scheme: dark) { :root { --bg: #181715; --card: #22201d; --ink: #ece7de; --muted: #a39b8f; --line: #36322c; --accent: #d9a35b; --ok: #6fbf7e; --warn: #e07a6a; } }
* { box-sizing: border-box; }
body { margin: 0; font: 15px/1.5 system-ui, sans-serif; background: var(--bg); color: var(--ink); }
header { display: flex; align-items: center; gap: 1rem; padding: 1rem 1.5rem; border-bottom: 1px solid var(--line); flex-wrap: wrap; }
header h1 { margin: 0; font-size: 1.25rem; }
.pill { padding: .15rem .6rem; border-radius: 99px; font-size: .85rem; border: 1px solid currentColor; }
.pill.ok { color: var(--ok); } .pill.away { color: var(--warn); }
.muted { color: var(--muted); }
main { display: grid; grid-template-columns: minmax(240px, 340px) 1fr; gap: 1.5rem; padding: 1.5rem; }
@media (max-width: 800px) { main { grid-template-columns: 1fr; } }
section { background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: 1rem 1.25rem; }
h2 { font-size: 1rem; margin: 0 0 .75rem; }
ul.files { list-style: none; margin: 0 0 1rem; padding: 0; max-height: 50vh; overflow: auto; }
ul.files li { display: flex; justify-content: space-between; gap: .5rem; padding: .2rem .4rem; border-radius: 6px; }
ul.files li.on { background: color-mix(in srgb, var(--accent) 15%, transparent); }
ul.files a { color: var(--ink); text-decoration: none; overflow-wrap: anywhere; } ul.files span { color: var(--muted); font-size: .8rem; white-space: nowrap; }
input, textarea { width: 100%; font: inherit; color: inherit; background: var(--bg); border: 1px solid var(--line); border-radius: 6px; padding: .45rem .6rem; }
textarea { min-height: 45vh; font-family: ui-monospace, monospace; font-size: .9rem; }
.row { display: flex; gap: .5rem; margin-top: .6rem; flex-wrap: wrap; }
button { font: inherit; padding: .4rem .9rem; border-radius: 6px; border: 1px solid var(--accent); background: var(--accent); color: var(--card); cursor: pointer; }
button.quiet { background: transparent; color: var(--warn); border-color: var(--warn); }
.wide { grid-column: 1 / -1; display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 1.5rem; }
pre { margin: 0; max-height: 30vh; overflow: auto; font-size: .8rem; white-space: pre-wrap; user-select: text; }
</style></head><body>
<header>
  <h1>${esc(v.name)}</h1>
  <span class="pill ${s.connected ? 'ok' : 'away'}">${s.connected ? w.online : w.offline}</span>
  <span class="muted">${w.devices}: ${s.peers.length ? s.peers.map((p) => esc(p.name)).join(', ') : w.none}</span>
  <span class="muted">${w.lastSync}: ${s.lastSync ? clock(s.lastSync) : w.never}</span>
  <form method="post" action="/sync"><button class="quiet" style="color:var(--accent);border-color:var(--accent)">${w.syncNow}</button></form>
</header>
<main>
  <section>
    <h2>${w.files} (${v.files.length})</h2>
    <ul class="files">${v.files.map(file).join('')}</ul>
    <form method="post" action="/save"><h2>${w.newNote}</h2><input name="path" placeholder="${w.path}" required>
      <textarea name="text" style="min-height:6rem;margin-top:.5rem"></textarea><div class="row"><button>${w.save}</button></div></form>
  </section>
  <section>${editor}</section>
  <div class="wide">
    <section><h2>${w.conflicts} (${v.conflicts.length})</h2>${v.conflicts.length ? `<ul>${v.conflicts.map((c) => `<li><b>${esc(c.path)}</b>: ${esc(c.kept)} ${w.kept}, ${esc(c.moved)} ${w.copy} <a href="/?open=${encodeURIComponent(c.copy)}">${esc(c.copy)}</a></li>`).join('')}</ul>` : `<p class="muted">${w.none}</p>`}</section>
    <section><h2>${w.log}</h2><pre>${esc(v.log.slice(-60).reverse().join('\n'))}</pre><p class="muted" style="font-size:.75rem;margin-top:.5rem">${esc(v.id)}</p></section>
  </div>
</main></body></html>`;
}
