require("@nomicfoundation/hardhat-toolbox");
require("dotenv").config();

/**
 * Hardhat Configuration for DelegateRegistry Vulnerability PoC
 * 
 * This configuration sets up a mainnet fork for safely demonstrating
 * the multicall delegatecall vulnerability without affecting real assets.
 * 
 * SECURITY NOTICE:
 * - This PoC is for educational and responsible disclosure purposes only
 * - Do NOT use this against mainnet or any production systems
 * - If a bug is found, disclose via Immunefi or directly to delegate.xyz
 */

// Use environment variable or default to public RPC (rate limited)
const MAINNET_RPC_URL = process.env.MAINNET_RPC_URL || "https://eth.llamarpc.com";

// Use latest block for public RPCs (they may not have historical state)
// Set FORK_BLOCK in .env for specific block testing with archive node
const FORK_BLOCK_NUMBER = process.env.FORK_BLOCK || undefined;

module.exports = {
  solidity: {
    version: "0.8.21",
    settings: {
      optimizer: {
        enabled: true,
        runs: 200
      },
      viaIR: true
    }
  },
  networks: {
    hardhat: {
      forking: {
        url: MAINNET_RPC_URL,
        blockNumber: FORK_BLOCK_NUMBER ? parseInt(FORK_BLOCK_NUMBER) : undefined,
        enabled: true
      },
      chainId: 1,
      // Allow impersonation for testing
      allowUnlimitedContractSize: true
    },
    localhost: {
      url: "http://127.0.0.1:8545",
      chainId: 31337
    }
  },
  mocha: {
    timeout: 120000 // 2 minutes for fork tests
  },
  paths: {
    sources: "./contracts",
    tests: "./test",
    cache: "./cache",
    artifacts: "./artifacts"
  }
};
