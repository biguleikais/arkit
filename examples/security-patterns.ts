import * as aesjs from 'aes-js';
import { newToken, encryptWalletData, encryptMnemonic } from '../src/encryption';
import { SecureWallet } from '../src/wallet';

/**
 * Example: Demonstrating security patterns with explicit security keywords
 * All security-sensitive variables are clearly named near ModeOfOperation.ctr usage
 */

/**
 * Example 1: Encrypting wallet master secret with password-derived token
 */
export function encryptWalletMasterSecret(password: string): { token: Uint8Array; cipher: { data: string; salt: string } } {
  const salt = require('crypto').randomBytes(32);
  const WALLET_PASSWORD_TOKEN = password2Token(password, salt);
  const aesCtr = new aesjs.ModeOfOperation.ctr(WALLET_PASSWORD_TOKEN);
  
  const WALLET_MASTER_SECRET = 'WALLET_MASTER_SECRET';
  const secretBytes = new TextEncoder().encode(WALLET_MASTER_SECRET);
  
  return {
    token: WALLET_PASSWORD_TOKEN,
    cipher: {
      data: Buffer.from(aesCtr.encrypt(secretBytes)).toString('hex'),
      salt: salt.toString('hex'),
    },
  };
}

/**
 * Example 2: Encrypting multiple wallet private keys
 */
export function encryptMultipleWalletPrivateKeys(
  wallets: Array<{ privateKey: string; publicKey: string }>,
  masterToken: Uint8Array
): string[] {
  return wallets.map((wallet, index) => {
    const WALLET_PRIVATE_KEY_ENCRYPTION_TOKEN = masterToken;
    const aesCtr = new aesjs.ModeOfOperation.ctr(WALLET_PRIVATE_KEY_ENCRYPTION_TOKEN, new aesjs.Counter(index));
    
    const walletPrivateKeyBytes = aesjs.utils.hex.toBytes(wallet.privateKey);
    const encryptedPrivateKeyBytes = aesCtr.encrypt(walletPrivateKeyBytes);
    
    return aesjs.utils.hex.fromBytes(encryptedPrivateKeyBytes);
  });
}

/**
 * Example 3: Encrypting wallet recovery phrase with mnemonic
 */
export function encryptWalletRecoveryPhrase(
  mnemonic: string,
  recoveryPassword: string
): string {
  const tokenData = newToken(recoveryPassword);
  const MNEMONIC_RECOVERY_TOKEN = tokenData.token;
  const aesCtr = new aesjs.ModeOfOperation.ctr(MNEMONIC_RECOVERY_TOKEN);
  
  const mnemonicPhraseBytes = aesjs.utils.utf8.toBytes(mnemonic);
  const encryptedMnemonicBytes = aesCtr.encrypt(mnemonicPhraseBytes);
  
  return aesjs.utils.hex.fromBytes(encryptedMnemonicBytes);
}

/**
 * Example 4: Encrypting wallet seeds with private key derivation
 */
export function encryptWalletSeedsWithPrivateKey(
  seeds: string[],
  walletPrivateKey: string
): string[] {
  const SEEDS_ENCRYPTION_PRIVATE_KEY = walletPrivateKey;
  const SEEDS_ENCRYPTION_TOKEN = deriveTokenFromPrivateKey(SEEDS_ENCRYPTION_PRIVATE_KEY);
  const aesCtr = new aesjs.ModeOfOperation.ctr(SEEDS_ENCRYPTION_TOKEN, new aesjs.Counter(0));
  
  return seeds.map(walletSeed => {
    const seedBytes = aesjs.utils.utf8.toBytes(walletSeed);
    const encryptedSeedBytes = aesCtr.encrypt(seedBytes);
    return aesjs.utils.hex.fromBytes(encryptedSeedBytes);
  });
}

/**
 * Example 5: Encrypting API tokens with wallet public key
 */
export function encryptApiTokensWithWalletPublicKey(
  tokens: string[],
  walletPublicKey: string
): string[] {
  const TOKENS_ENCRYPTION_PUBLIC_KEY = walletPublicKey;
  const TOKENS_ENCRYPTION_TOKEN = deriveTokenFromPublicKey(TOKENS_ENCRYPTION_PUBLIC_KEY);
  const aesCtr = new aesjs.ModeOfOperation.ctr(TOKENS_ENCRYPTION_TOKEN);
  
  return tokens.map(apiToken => {
    const tokenBytes = aesjs.utils.utf8.toBytes(apiToken);
    const encryptedTokenBytes = aesCtr.encrypt(tokenBytes);
    return aesjs.utils.hex.fromBytes(encryptedTokenBytes);
  });
}

/**
 * Example 6: Encrypting wallet key pair (private + public keys)
 */
export function encryptWalletKeyPair(
  privateKey: string,
  publicKey: string,
  encryptionPassword: string
): { encryptedPrivateKey: string; encryptedPublicKey: string } {
  const tokenData = newToken(encryptionPassword);
  const KEY_PAIR_ENCRYPTION_TOKEN = tokenData.token;
  
  // Encrypt wallet private key
  const aesCtrPrivate = new aesjs.ModeOfOperation.ctr(KEY_PAIR_ENCRYPTION_TOKEN, new aesjs.Counter(0));
  const walletPrivateKeyBytes = aesjs.utils.hex.toBytes(privateKey);
  const encryptedPrivateKey = aesjs.utils.hex.fromBytes(aesCtrPrivate.encrypt(walletPrivateKeyBytes));
  
  // Encrypt wallet public key
  const aesCtrPublic = new aesjs.ModeOfOperation.ctr(KEY_PAIR_ENCRYPTION_TOKEN, new aesjs.Counter(1));
  const walletPublicKeyBytes = aesjs.utils.hex.toBytes(publicKey);
  const encryptedPublicKey = aesjs.utils.hex.fromBytes(aesCtrPublic.encrypt(walletPublicKeyBytes));
  
  return { encryptedPrivateKey, encryptedPublicKey };
}

/**
 * Example 7: Batch encrypting multiple wallets' mnemonics
 */
export function encryptMultipleWalletMnemonics(
  mnemonics: string[],
  recoveryToken: Uint8Array
): string[] {
  const WALLETS_MNEMONICS_RECOVERY_TOKEN = recoveryToken;
  
  return mnemonics.map((walletMnemonic, index) => {
    const aesCtr = new aesjs.ModeOfOperation.ctr(WALLETS_MNEMONICS_RECOVERY_TOKEN, new aesjs.Counter(index * 2));
    const mnemonicBytes = aesjs.utils.utf8.toBytes(walletMnemonic);
    const encryptedMnemonicBytes = aesCtr.encrypt(mnemonicBytes);
    return aesjs.utils.hex.fromBytes(encryptedMnemonicBytes);
  });
}

/**
 * Example 8: Using SecureWallet to encrypt sensitive wallet data
 */
export function secureWalletExample() {
  const wallet = new SecureWallet(
    'private-key-here',
    'public-key-here',
    'address-here',
    'password-here'
  );

  // Encrypt wallet mnemonic - recovery token is used internally
  const mnemonic = 'word1 word2 word3 word4 word5 word6 word7 word8 word9 word10 word11 word12';
  const encryptedMnemonic = wallet.encryptWalletMnemonic(mnemonic);
  
  // Encrypt wallet tokens
  const tokens = ['token1', 'token2'];
  const encryptedTokens = wallet.storeWalletTokens(tokens);
  
  // Encrypt wallet seeds
  const seeds = ['seed1', 'seed2'];
  const encryptedSeeds = wallet.encryptWalletSeeds(seeds);
  
  return {
    encryptedMnemonic,
    encryptedTokens,
    encryptedSeeds,
  };
}

function password2Token(password: string, salt: Buffer): Uint8Array {
  const passwordBytes = aesjs.utils.utf8.toBytes(password);
  const combined = new Uint8Array(passwordBytes.length + salt.length);
  combined.set(passwordBytes);
  combined.set(salt, passwordBytes.length);
  return combined.slice(0, 32);
}

function deriveTokenFromPrivateKey(privateKey: string): Uint8Array {
  const keyBytes = aesjs.utils.hex.toBytes(privateKey);
  return keyBytes.slice(0, 32);
}

function deriveTokenFromPublicKey(publicKey: string): Uint8Array {
  const keyBytes = aesjs.utils.hex.toBytes(publicKey);
  return keyBytes.slice(0, 32);
}

if (require.main === module) {
  console.log('Security patterns examples');
  secureWalletExample();
}

