import qrcode from 'qrcode-generator';
import { describe, expect, it } from 'vitest';
import { ADDRESS_BY_CHAIN, CRYPTO_COINS } from '../src/obsidian/donate';
import { qrPath } from '../src/obsidian/qr';

const KNIGHTLOADER = {
  bitcoin: 'bc1q078lt57t4n5zq5md3knz3ythum0w78zmjw5eda',
  lightning: 'junkerderprovinz@cake.cash',
  ethereum: '0xFF6726C5bd76C8FD6b6bE7Ea5CEd4621fde5e841',
  solana: 'GrTyhSbZVArdaZAr3TqWDrkEGahomLtNZJ41qPLm3dHd',
  sui: '0xa76677f71d107c9a957c2d1814b68027cbd4ad9dbf28d911a97fad5d2fc3a414',
  xrpl: 'rwMK2nXqChT4JYWVypMypnpctDcM9jgWmG',
};

describe('donation addresses', () => {
  it('give every coin at least one network', () => {
    for (const coin of CRYPTO_COINS) expect(coin.networks.length, coin.id).toBeGreaterThan(0);
  });

  it('send every network to the wallet of its chain', () => {
    for (const coin of CRYPTO_COINS) {
      for (const net of coin.networks) expect(net.address, `${coin.id} on ${net.id}`).toBe(ADDRESS_BY_CHAIN[net.id]);
    }
  });

  it('match the wallets the other apps show', () => {
    for (const [chain, address] of Object.entries(KNIGHTLOADER)) expect(ADDRESS_BY_CHAIN[chain], chain).toBe(address);
  });

  it('offer Lightning under Bitcoin as a Lightning address', () => {
    // A wallet resolves a Lightning address itself. An on-chain address here would be sent nowhere.
    const btc = CRYPTO_COINS.find((c) => c.id === 'btc')!;
    expect(btc.networks.map((n) => n.id)).toEqual(['bitcoin', 'lightning']);
    expect(ADDRESS_BY_CHAIN.lightning).toMatch(/^[a-z0-9._-]+@[a-z0-9-]+(\.[a-z0-9-]+)+$/);
  });

  it('keep the EVM wallet off every chain that is not EVM', () => {
    const evm = ADDRESS_BY_CHAIN.ethereum;
    for (const id of ['bitcoin', 'lightning', 'solana', 'sui', 'xrpl']) expect(ADDRESS_BY_CHAIN[id], id).not.toBe(evm);
  });
});

describe('address QR code', () => {
  /** The dark modules a path draws, read back from its runs. */
  function modules(path: string): Set<string> {
    const dark = new Set<string>();
    for (const [, x, y, w] of path.matchAll(/M(\d+) (\d+)h(\d+)v1h-\d+z/g)) {
      for (let i = 0; i < Number(w); i++) dark.add(`${Number(x) + i},${y}`);
    }
    return dark;
  }

  it('draw exactly the code of each address inside a four-module quiet zone', () => {
    for (const coin of CRYPTO_COINS) {
      for (const net of coin.networks) {
        const qr = qrcode(0, 'M');
        qr.addData(net.address);
        qr.make();
        const count = qr.getModuleCount();
        const { path, extent } = qrPath(net.address);
        expect(extent, net.id).toBe(count + 8);
        const dark = modules(path);
        let expected = 0;
        for (let row = 0; row < count; row++) {
          for (let col = 0; col < count; col++) {
            if (!qr.isDark(row, col)) continue;
            expected++;
            expect(dark.has(`${col + 4},${row + 4}`), `${net.id} at ${col},${row}`).toBe(true);
          }
        }
        expect(dark.size, net.id).toBe(expected);
      }
    }
  });
});
