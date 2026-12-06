// The donation addresses, the same as in every app of the family. Each chain a
// donor can pick carries its own address, so a coin is never offered on a
// chain where the address does not exist.

export interface CryptoNetwork {
  id: string;
  /** The chain as a donor's wallet names it. */
  name: string;
  address: string;
  /** The account needs no destination tag or memo, which exchanges often ask for. */
  noTag?: boolean;
}

export interface CryptoCoin {
  id: string;
  symbol: string;
  name: string;
  networks: CryptoNetwork[];
}

const BTC = 'bc1q078lt57t4n5zq5md3knz3ythum0w78zmjw5eda';
/** One key controls this address on every EVM chain. */
const EVM = '0xFF6726C5bd76C8FD6b6bE7Ea5CEd4621fde5e841';
const SOL = 'GrTyhSbZVArdaZAr3TqWDrkEGahomLtNZJ41qPLm3dHd';
const SUI = '0xa76677f71d107c9a957c2d1814b68027cbd4ad9dbf28d911a97fad5d2fc3a414';
const XRP = 'rwMK2nXqChT4JYWVypMypnpctDcM9jgWmG';
/** A Lightning address, which the donor's wallet resolves itself. */
const LN = 'junkerderprovinz@cake.cash';

const ETHEREUM: CryptoNetwork = { id: 'ethereum', name: 'Ethereum', address: EVM };
const BASE: CryptoNetwork = { id: 'base', name: 'Base', address: EVM };
const OPTIMISM: CryptoNetwork = { id: 'optimism', name: 'Optimism', address: EVM };
const BSC: CryptoNetwork = { id: 'bsc', name: 'BNB Smart Chain', address: EVM };
const SOLANA: CryptoNetwork = { id: 'solana', name: 'Solana', address: SOL };

export const CRYPTO_COINS: CryptoCoin[] = [
  {
    id: 'btc',
    symbol: 'BTC',
    name: 'Bitcoin',
    networks: [
      { id: 'bitcoin', name: 'Bitcoin', address: BTC },
      { id: 'lightning', name: 'Lightning', address: LN },
    ],
  },
  // Native ETH only. On BNB Smart Chain, ETH is a bridged token.
  { id: 'eth', symbol: 'ETH', name: 'Ethereum', networks: [ETHEREUM, BASE, OPTIMISM] },
  { id: 'usdt', symbol: 'USDT', name: 'Tether', networks: [ETHEREUM, BSC, SOLANA] },
  { id: 'usdc', symbol: 'USDC', name: 'USD Coin', networks: [ETHEREUM, BASE, SOLANA] },
  { id: 'bnb', symbol: 'BNB', name: 'BNB', networks: [BSC] },
  { id: 'sol', symbol: 'SOL', name: 'Solana', networks: [SOLANA] },
  { id: 'sui', symbol: 'SUI', name: 'Sui', networks: [{ id: 'sui', name: 'Sui', address: SUI }] },
  { id: 'xrp', symbol: 'XRP', name: 'XRP', networks: [{ id: 'xrpl', name: 'XRP Ledger', address: XRP, noTag: true }] },
];

/** Which wallet each chain must resolve to, kept apart so the test has something to hold the list against. */
export const ADDRESS_BY_CHAIN: Record<string, string> = {
  bitcoin: BTC,
  lightning: LN,
  ethereum: EVM,
  base: EVM,
  optimism: EVM,
  bsc: EVM,
  solana: SOL,
  sui: SUI,
  xrpl: XRP,
};
