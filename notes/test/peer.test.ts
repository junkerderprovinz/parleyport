import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { fromUtf8, utf8 } from '../src/sync/bytes';
import { SyncPeer } from '../src/sync/peer';
import { MemoryStore } from '../src/sync/memoryStore';
import { type Running, countedTimers, nodeTimers, startRelay, until } from './relayHarness';

// Whole devices on a real relay: a change on one shows up on the others
// without anybody pressing a button.

let relay: Running;
const peers: SyncPeer[] = [];
const secret = new Uint8Array(16).fill(4);

beforeAll(async () => {
  relay = await startRelay();
}, 180_000);

afterAll(async () => {
  for (const p of peers) p.stop();
  await relay?.stop();
});

async function device(name: string, seedByte: number, store = new MemoryStore(), timers = nodeTimers) {
  const p = await SyncPeer.create({ relayUrl: relay.url, secret, seed: new Uint8Array(32).fill(seedByte), name, deployment: 'test', store, pokeDelay: 50, timers });
  peers.push(p);
  await p.start();
  return { peer: p, store };
}

const has = async (store: MemoryStore, path: string, text: string) => (await store.exists(path)) && fromUtf8(await store.read(path)) === text;

async function eventually(check: () => Promise<boolean>, ms = 15_000) {
  const end = Date.now() + ms;
  while (!(await check())) {
    if (Date.now() > end) throw new Error('timed out waiting');
    await new Promise((r) => setTimeout(r, 50));
  }
}

describe('devices on a relay', () => {
  it('brings over what was there before the other device came', async () => {
    const pc = new MemoryStore();
    await pc.write('Vorher.md', utf8('schon da'));
    await device('PC', 31, pc);
    const phone = await device('Phone', 32);
    await eventually(() => has(phone.store, 'Vorher.md', 'schon da'));
  });

  it('carries an edit, a rename and a deletion as they happen', async () => {
    const a = await device('A', 33);
    const b = await device('B', 34);
    await until(() => a.peer.status().peers.some((p) => p.name === 'B'));
    await a.store.write('Live.md', utf8('eins'));
    await a.peer.changed('Live.md');
    await eventually(() => has(b.store, 'Live.md', 'eins'));
    await b.store.write('Live.md', utf8('zwei'));
    await b.peer.changed('Live.md');
    await eventually(() => has(a.store, 'Live.md', 'zwei'));
    await a.store.rename('Live.md', 'Archiv/Live.md');
    await a.peer.renamed('Live.md', 'Archiv/Live.md');
    await eventually(async () => !(await b.store.exists('Live.md')) && (await has(b.store, 'Archiv/Live.md', 'zwei')));
    await b.store.remove('Archiv/Live.md');
    await b.peer.deleted('Archiv/Live.md');
    await eventually(async () => !(await a.store.exists('Archiv/Live.md')));
  }, 30_000);

  it('keeps time only with the timers it is given', async () => {
    const { timers, calls } = countedTimers();
    const a = await device('Uhr', 35, new MemoryStore(), timers);
    expect(calls.setInterval).toBe(1);
    await a.store.write('Takt.md', utf8('tick'));
    await a.peer.changed('Takt.md');
    expect(calls.setTimeout).toBeGreaterThan(0);
    a.peer.stop();
    expect(calls.clearInterval).toBe(1);
    expect(calls.clearTimeout).toBeGreaterThan(0);
  });
});
