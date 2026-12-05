import { describe, expect, it } from 'vitest';
import { ADDRESS_BY_CHAIN, CRYPTO_COINS } from '../src/obsidian/donate';

const KNIGHTLOADER = {
  bitcoin: 'bc1q078lt57t4n5zq5md3knz3ythum0w78zmjw5eda',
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
});
