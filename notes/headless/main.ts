import { existsSync } from 'node:fs';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { type IncomingMessage, type ServerResponse, createServer } from 'node:http';
import { join } from 'node:path';
import { fromBase64, fromUtf8, randomBytes, toBase64, utf8 } from '../src/sync/bytes';
import { SyncPeer } from '../src/sync/peer';
import { phraseToSecret } from '../src/sync/phrase';
import type { Conflict, SyncState } from '../src/sync/engine';
import { FsHistory, FsStore } from './fsStore';
import { page } from './page';

// A device without a screen: it keeps a folder in sync and stays online, so
// a phone and a desktop that are never on at the same time still meet through
// it. The small web page shows what it holds and lets a tester change a note
// as a third device would.

const data = process.env.PARLEYPORT_NOTES_DATA ?? '/data';
const words = process.env.PARLEYPORT_NOTES_WORDS ?? '';
const name = process.env.PARLEYPORT_NOTES_NAME ?? 'Headless';
const port = Number(process.env.PARLEYPORT_NOTES_PORT ?? 8080);

const log: string[] = [];
const note = (line: string) => {
  const stamped = `${new Date().toTimeString().slice(0, 8)} ${line}`;
  console.log(stamped);
  log.push(stamped);
  if (log.length > 200) log.shift();
};

async function seed(): Promise<Uint8Array> {
  const file = join(data, 'seed');
  if (existsSync(file)) return fromBase64((await readFile(file, 'utf8')).trim());
  const s = randomBytes(32);
  await writeFile(file, toBase64(s), { mode: 0o600 });
  return s;
}

async function main(): Promise<void> {
  if (!words) throw new Error('PARLEYPORT_NOTES_WORDS is not set: give the twelve words of the group');
  const vault = join(data, 'vault');
  await mkdir(vault, { recursive: true });
  const statePath = join(data, 'state.json');
  const conflictsPath = join(data, 'conflicts.json');
  const conflicts: Conflict[] = existsSync(conflictsPath) ? (JSON.parse(await readFile(conflictsPath, 'utf8')) as Conflict[]) : [];
  const saveConflicts = () => writeFile(conflictsPath, JSON.stringify(conflicts));
  const state = existsSync(statePath) ? (JSON.parse(await readFile(statePath, 'utf8')) as SyncState) : undefined;
  let saving: ReturnType<typeof setTimeout> | null = null;
  const store = new FsStore(vault);
  const peer = await SyncPeer.create({
    relayUrl: process.env.PARLEYPORT_NOTES_RELAY,
    secret: phraseToSecret(words),
    seed: await seed(),
    name,
    deployment: 'headless',
    store,
    timers: { setTimeout, clearTimeout, setInterval, clearInterval },
    history: new FsHistory(join(data, 'history')),
    state,
    onState: (s) => {
      saving ??= setTimeout(() => {
        saving = null;
        void writeFile(statePath, JSON.stringify(s));
      }, 500);
    },
    onConflict: (c) => {
      conflicts.push(c);
      void saveConflicts();
    },
    onResolved: (copy) => {
      const i = conflicts.findIndex((c) => c.copy === copy);
      if (i < 0) return;
      conflicts.splice(i, 1);
      void saveConflicts();
    },
    log: note,
  });
  await peer.start();
  note(`${name} is ${peer.id}`);
  // A folder can change under the peer without telling it, so it looks again now and then.
  setInterval(() => void peer.engine.scan().then(() => peer.sweep()), 30_000);

  const server = createServer((req, res) => {
    void handle(req, res).catch((e: Error) => {
      res.writeHead(500, { 'content-type': 'text/plain; charset=utf-8' }).end(e.message);
    });
  });

  async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const url = new URL(req.url ?? '/', 'http://peer');
    const german = (req.headers['accept-language'] ?? '').toLowerCase().startsWith('de');
    if (req.method === 'GET' && url.pathname === '/') {
      const files = (await store.list()).sort((a, b) => a.path.localeCompare(b.path));
      const open = url.searchParams.get('open');
      const text = open && (await store.exists(open)) ? fromUtf8(await store.read(open)) : null;
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(page({ german, name, status: peer.status(), files, open, text, log, conflicts, id: peer.id }));
      return;
    }
    if (req.method === 'GET' && url.pathname === '/api/status') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ...peer.status(), conflicts, files: (await store.list()).map((f) => f.path).sort() }));
      return;
    }
    if (req.method === 'POST' && url.pathname === '/save') {
      const form = new URLSearchParams(await body(req));
      const path = (form.get('path') ?? '').trim();
      if (!path) throw new Error('no path');
      if (form.get('delete')) {
        await store.remove(path);
        await peer.deleted(path);
      } else {
        await store.write(path, utf8((form.get('text') ?? '').replace(/\r\n/g, '\n')));
        await peer.changed(path);
      }
      res.writeHead(303, { location: form.get('delete') ? '/' : `/?open=${encodeURIComponent(path)}` }).end();
      return;
    }
    if (req.method === 'POST' && url.pathname === '/sync') {
      peer.sweep();
      res.writeHead(303, { location: '/' }).end();
      return;
    }
    res.writeHead(404).end();
  }

  server.listen(port, () => note(`status page on port ${port}`));
  const stop = () => {
    peer.stop();
    server.close();
    process.exit(0);
  };
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}

function body(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

main().catch((e: Error) => {
  console.error(e.message);
  process.exit(1);
});
