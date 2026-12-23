export const CHAINS = {
  ethereum: {
    name: 'ethereum',
    chainId: 1,
    nativeSymbol: 'ETH',
    explorer: 'https://etherscan.io',
    rpcs: [
      'https://ethereum-rpc.publicnode.com',
      'https://eth.llamarpc.com',
      'https://1rpc.io/eth',
    ],
  },
  base: {
    name: 'base',
    chainId: 8453,
    nativeSymbol: 'ETH',
    explorer: 'https://basescan.org',
    rpcs: [
      'https://mainnet.base.org',
      'https://base-rpc.publicnode.com',
      'https://1rpc.io/base',
    ],
  },
  arbitrum: {
    name: 'arbitrum',
    chainId: 42161,
    nativeSymbol: 'ETH',
    explorer: 'https://arbiscan.io',
    rpcs: [
      'https://arb1.arbitrum.io/rpc',
      'https://arbitrum-one-rpc.publicnode.com',
      'https://1rpc.io/arb',
    ],
  },
  bsc: {
    name: 'bsc',
    chainId: 56,
    nativeSymbol: 'BNB',
    explorer: 'https://bscscan.com',
    rpcs: [
      'https://bsc-dataseed.bnbchain.org',
      'https://bsc-rpc.publicnode.com',
      'https://1rpc.io/bnb',
    ],
  },
  'bsc-testnet': {
    name: 'bsc-testnet',
    chainId: 97,
    nativeSymbol: 'tBNB',
    explorer: 'https://testnet.bscscan.com',
    rpcs: [
      'https://data-seed-prebsc-1-s1.bnbchain.org:8545',
      'https://bsc-testnet-rpc.publicnode.com',
      'https://data-seed-prebsc-2-s1.bnbchain.org:8545',
    ],
  },
  optimism: {
    name: 'optimism',
    chainId: 10,
    nativeSymbol: 'ETH',
    explorer: 'https://optimistic.etherscan.io',
    rpcs: [
      'https://mainnet.optimism.io',
      'https://optimism-rpc.publicnode.com',
      'https://1rpc.io/op',
    ],
  },
  polygon: {
    name: 'polygon',
    chainId: 137,
    nativeSymbol: 'POL',
    explorer: 'https://polygonscan.com',
    rpcs: [
      'https://polygon-bor-rpc.publicnode.com',
      'https://1rpc.io/matic',
      'https://polygon.llamarpc.com',
    ],
  },
};

const ALIASES = {
  eth: 'ethereum',
  mainnet: 'ethereum',
  '1': 'ethereum',
  '8453': 'base',
  arb: 'arbitrum',
  arb1: 'arbitrum',
  'arbitrum-one': 'arbitrum',
  '42161': 'arbitrum',
  bnb: 'bsc',
  'bnb-chain': 'bsc',
  'bsc-mainnet': 'bsc',
  '56': 'bsc',
  bsctest: 'bsc-testnet',
  'bnb-testnet': 'bsc-testnet',
  chapel: 'bsc-testnet',
  '97': 'bsc-testnet',
  op: 'optimism',
  'op-mainnet': 'optimism',
  '10': 'optimism',
  matic: 'polygon',
  pol: 'polygon',
  '137': 'polygon',
};

export function resolveChain(chainInput = 'ethereum') {
  const key = String(chainInput || 'ethereum').trim().toLowerCase();
  const canonical = ALIASES[key] || key;
  const config = CHAINS[canonical];
  if (!config) {
    throw new Error(
      `Unsupported chain "${chainInput}". Supported: ${Object.keys(CHAINS).join(', ')}`,
    );
  }
  return config;
}
