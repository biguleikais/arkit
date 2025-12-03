import { SecureWallet, WalletManager } from '../src/wallet';
import * as aesjs from 'aes-js';

/**
 * Example: Managing wallets with encryption
 */
function walletManagementExample() {
  const walletManager = new WalletManager();

  // Add wallets
  walletManager.addWallet(
    'wallet-1',
    'private-key-1',
    'public-key-1',
    'address-1',
    'password123'
  );

  walletManager.addWallet(
    'wallet-2',
    'private-key-2',
    'public-key-2',
    'address-2',
    'password456'
  );

  // Encrypt all private keys
  const encryptedPrivateKeys = walletManager.encryptAllPrivateKeys();
  console.log('Encrypted private keys:', Array.from(encryptedPrivateKeys.keys()));

  // Encrypt wallet tokens
  const tokens = ['token1', 'token2', 'token3'];
  const encryptedTokens = walletManager.getEncryptedWalletTokens('wallet-1', tokens);
  console.log('Encrypted tokens:', encryptedTokens);
}

/**
 * Example: Encrypting mnemonic phrases
 */
function mnemonicExample() {
  const wallet = new SecureWallet(
    'private-key',
    'public-key',
    'address',
    'recovery-password'
  );

  const mnemonic = 'word1 word2 word3 word4 word5 word6 word7 word8 word9 word10 word11 word12';
  const encryptedMnemonic = wallet.encryptWalletMnemonic(mnemonic);
  console.log('Encrypted mnemonic:', encryptedMnemonic);
}

/**
 * Example: Encrypting wallet seeds
 */
function seedsExample() {
  const wallet = new SecureWallet(
    'private-key',
    'public-key',
    'address',
    'password'
  );

  const seeds = ['seed1', 'seed2', 'seed3'];
  const encryptedSeeds = wallet.encryptWalletSeeds(seeds);
  console.log('Encrypted seeds:', encryptedSeeds);
}

/**
 * Example: Using different counter values for tokens
 */
function tokenEncryptionExample() {
  const walletPrivateKey = 'your-private-key-here';
  const token = deriveTokenFromPrivateKey(walletPrivateKey);
  
  // Encrypt tokens with different counter values
  const tokens = ['api-token-1', 'api-token-2', 'api-token-3'];
  
  tokens.forEach((tokenStr, index) => {
    const aesCtr = new aesjs.ModeOfOperation.ctr(token, new aesjs.Counter(index * 5));
    const tokenBytes = aesjs.utils.utf8.toBytes(tokenStr);
    const encryptedBytes = aesCtr.encrypt(tokenBytes);
    const encryptedHex = aesjs.utils.hex.fromBytes(encryptedBytes);
    console.log(`Token ${index + 1} encrypted:`, encryptedHex);
  });
}

function deriveTokenFromPrivateKey(privateKey: string): Uint8Array {
  const keyBytes = aesjs.utils.hex.toBytes(privateKey);
  return keyBytes.slice(0, 32);
}

if (require.main === module) {
  walletManagementExample();
  mnemonicExample();
  seedsExample();
  tokenEncryptionExample();
}

