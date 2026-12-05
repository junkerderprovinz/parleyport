import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { fromUtf8, utf8 } from '../src/sync/bytes';
import { deriveKeys, memberFromSeed } from '../src/sync/crypto';
import { RelayClient } from '../src/sync/relay';
import { countedTimers, nodeTimers, startRelay, startGoMember, type Running, until } from './relayHarness';

// A real ParleyPort relay and a member built from the kit, both from this
// repository, so the client is tested against the code it has to talk to.

const keys = deriveKeys('interop', new Uint8Array(16).fill(9));
let relay: Running;
const clients: RelayClient[] = [];

beforeAll(async () => {
  relay = await startRelay();
}, 180_000);

afterAll(async () => {
  for (const c of clients) c.close();
  await relay?.stop();
});

async function client(seedByte: number, name: string, serve = async (call: { body: Uint8Array; path: string }) => ({ status: 200, body: utf8(`${name}:${call.path}:${fromUtf8(call.body)}`) }), timers = nodeTimers) {
  const c = new RelayClient({ url: relay.url, keys, self: await memberFromSeed(new Uint8Array(32).fill(seedByte)), identity: { name, deployment: 'test' }, serve, timers });
  clients.push(c);
  c.start();
  return c;
}

describe('relay client', () => {
  it('sees a sibling with its sealed name and calls it', async () => {
    const a = await client(11, 'Alpha');
    const b = await client(12, 'Beta');
    await until(() => a.siblings().some((s) => s.id === b.id));
    expect(a.siblings().find((s) => s.id === b.id)?.name).toBe('Beta');
    const res = await a.call(b.id, 'POST', '/echo', utf8('hallo'));
    expect(res.status).toBe(200);
    expect(fromUtf8(res.body)).toBe('Beta:/echo:hallo');
  });

  it('learns the target recipient so the second call goes to it alone', async () => {
    const a = await client(13, 'Gamma');
    const b = await client(14, 'Delta');
    await until(() => a.siblings().some((s) => s.id === b.id));
    await a.call(b.id, 'GET', '/one');
    expect(a.recipientOf(b.id)).toBe(b.self.recipient);
    expect((await a.call(b.id, 'GET', '/two')).status).toBe(200);
  });

  it('hears when a sibling leaves', async () => {
    const a = await client(15, 'Epsilon');
    const b = await client(16, 'Zeta');
    await until(() => a.siblings().some((s) => s.id === b.id));
    b.close();
    await until(() => !a.siblings().some((s) => s.id === b.id));
  });

  it('fails a call to a member that is not there', async () => {
    const a = await client(17, 'Eta');
    await until(() => a.connected);
    await expect(a.call('0'.repeat(40), 'GET', '/x')).rejects.toThrow();
  });

  it('carries an answer of four megabytes', async () => {
    const big = new Uint8Array(4 << 20).map((_, i) => i % 251);
    const a = await client(18, 'Theta');
    const b = await client(19, 'Iota', async () => ({ status: 200, body: big }));
    await until(() => a.siblings().some((s) => s.id === b.id));
    const res = await a.call(b.id, 'GET', '/big');
    expect(res.body.length).toBe(big.length);
    expect(res.body[1000]).toBe(big[1000]);
  }, 30_000);

  it('times its calls with the timers it is given', async () => {
    const { timers, calls } = countedTimers();
    const a = await client(21, 'Lambda', undefined, timers);
    const b = await client(22, 'My');
    await until(() => a.siblings().some((s) => s.id === b.id));
    await a.call(b.id, 'GET', '/zeit');
    expect(calls.setTimeout).toBe(1);
    expect(calls.clearTimeout).toBe(1);
  });

  it('talks to a member built from the Go kit', async () => {
    const go = await startGoMember(relay.url);
    try {
      const a = await client(20, 'Kappa');
      await until(() => a.siblings().some((s) => s.id === go.id));
      expect(a.siblings().find((s) => s.id === go.id)?.name).toBe('Go member');
      const res = await a.call(go.id, 'POST', '/echo', utf8('von TypeScript'));
      expect(fromUtf8(res.body)).toBe(`go:${a.id}:von TypeScript`);
    } finally {
      await go.stop();
    }
  }, 60_000);
});
