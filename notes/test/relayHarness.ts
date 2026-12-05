import { type ChildProcess, execFileSync, spawn } from 'node:child_process';
import { mkdirSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Timers } from '../src/sync/relay';

// The relay and the Go member are built from this repository, so the client is held to the kit it ships with.
const repo = fileURLToPath(new URL('../../', import.meta.url));
const bin = join(tmpdir(), 'parleyport-notes-interop');
const exe = process.platform === 'win32' ? '.exe' : '';

export const nodeTimers: Timers = { setTimeout, clearTimeout, setInterval, clearInterval };

/** Node's timers, counting every call so a test can tell they were the ones used. */
export function countedTimers() {
  const calls = { setTimeout: 0, clearTimeout: 0, setInterval: 0, clearInterval: 0 };
  const timers = {
    setTimeout: (fn: () => void, ms: number) => (calls.setTimeout++, setTimeout(fn, ms)),
    clearTimeout: (id: NodeJS.Timeout) => (calls.clearTimeout++, clearTimeout(id)),
    setInterval: (fn: () => void, ms: number) => (calls.setInterval++, setInterval(fn, ms)),
    clearInterval: (id: NodeJS.Timeout) => (calls.clearInterval++, clearInterval(id)),
  };
  return { timers, calls };
}

export interface Running {
  url: string;
  id: string;
  stop(): Promise<void>;
}

function build(): void {
  mkdirSync(bin, { recursive: true });
  execFileSync('go', ['build', '-o', join(bin, 'parleyport' + exe), './cmd/parleyport'], { cwd: repo, stdio: 'inherit' });
  execFileSync('go', ['build', '-o', join(bin, 'interop' + exe), './notes/interop'], { cwd: repo, stdio: 'inherit' });
}

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = createServer();
    s.listen(0, '127.0.0.1', () => {
      const addr = s.address();
      s.close(() => (typeof addr === 'object' && addr ? resolve(addr.port) : reject(new Error('no port'))));
    });
  });
}

function stopper(p: ChildProcess): () => Promise<void> {
  return () =>
    new Promise((resolve) => {
      if (p.exitCode !== null) return resolve();
      p.once('exit', () => resolve());
      p.kill();
    });
}

export async function until(cond: () => boolean, ms = 10_000): Promise<void> {
  const end = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > end) throw new Error('timed out waiting');
    await new Promise((r) => setTimeout(r, 25));
  }
}

let built = false;

export async function startRelay(): Promise<Running> {
  if (!built) {
    build();
    built = true;
  }
  const port = await freePort();
  const p = spawn(join(bin, 'parleyport' + exe), [], {
    env: { ...process.env, PARLEYPORT_ADDR: `127.0.0.1:${port}`, PARLEYPORT_YGGDRASIL: 'off', PARLEYPORT_CERT_DIR: join(bin, 'certs') },
    stdio: 'ignore',
  });
  const url = `ws://127.0.0.1:${port}`;
  const end = Date.now() + 15_000;
  for (;;) {
    try {
      if ((await fetch(`http://127.0.0.1:${port}/health`)).ok) break;
    } catch {
      // not up yet
    }
    if (Date.now() > end) throw new Error('relay did not start');
    await new Promise((r) => setTimeout(r, 100));
  }
  return { url, id: '', stop: stopper(p) };
}

export async function startGoMember(relayUrl: string): Promise<Running> {
  const p = spawn(join(bin, 'interop' + exe), ['member', relayUrl], { stdio: ['ignore', 'pipe', 'inherit'] });
  const id = await new Promise<string>((resolve, reject) => {
    p.stdout!.once('data', (d: Buffer) => resolve(d.toString().trim()));
    p.once('exit', () => reject(new Error('go member exited')));
  });
  return { url: relayUrl, id, stop: stopper(p) };
}
