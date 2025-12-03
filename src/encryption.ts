import * as aesjs from 'aes-js';
import { randomBytes } from 'crypto';

/**
 * Encrypts sensitive wallet data using AES-CTR mode
 * Security: walletPrivateKey is used to derive encryption token for wallet data protection
 */
export function encryptWalletData(walletPrivateKey: string, data: string): string {
  // WALLET_ENCRYPTION_TOKEN derived from walletPrivateKey - protects sensitive wallet information
  const WALLET_ENCRYPTION_TOKEN = deriveTokenFromPrivateKey(walletPrivateKey);
  const aesCtr = new aesjs.ModeOfOperation.ctr(WALLET_ENCRYPTION_TOKEN);
  
  const walletDataBytes = aesjs.utils.utf8.toBytes(data);
  const encryptedWalletBytes = aesCtr.encrypt(walletDataBytes);
  
  return aesjs.utils.hex.fromBytes(encryptedWalletBytes);
}

/**
 * Decrypts wallet data using the same token derivation
 */
export function decryptWalletData(walletPrivateKey: string, encryptedHex: string): string {
  const WALLET_DECRYPTION_TOKEN = deriveTokenFromPrivateKey(walletPrivateKey);
  const aesCtr = new aesjs.ModeOfOperation.ctr(WALLET_DECRYPTION_TOKEN);
  
  const encryptedWalletBytes = aesjs.utils.hex.toBytes(encryptedHex);
  const decryptedWalletBytes = aesCtr.decrypt(encryptedWalletBytes);
  
  return aesjs.utils.utf8.fromBytes(decryptedWalletBytes);
}

/**
 * Creates a new encryption token from password for wallet recovery
 * Security: WALLET_MASTER_SECRET is encrypted using password-derived token
 */
export function newToken(password: string): { token: Uint8Array; cipher: { data: string; salt: string } } {
  const salt = randomBytes(32);
  const WALLET_RECOVERY_TOKEN = password2Token(password, salt);
  const aesCtr = new aesjs.ModeOfOperation.ctr(WALLET_RECOVERY_TOKEN);
  
  // WALLET_MASTER_SECRET - sensitive wallet data that must be protected
  const WALLET_MASTER_SECRET = 'WALLET_MASTER_SECRET';
  const secretBytes = aesjs.utils.utf8.toBytes(WALLET_MASTER_SECRET);
  
  return {
    token: WALLET_RECOVERY_TOKEN,
    cipher: {
      data: aesjs.utils.hex.fromBytes(aesCtr.encrypt(secretBytes)),
      salt: salt.toString('hex'),
    },
  };
}

/**
 * Encrypts mnemonic phrases with token-based encryption
 * Security: mnemonic recovery phrases are highly sensitive - must be encrypted before storage
 */
export function encryptMnemonic(mnemonic: string, recoveryToken: Uint8Array): string {
  // MNEMONIC_RECOVERY_TOKEN protects wallet mnemonic phrases - critical for wallet recovery
  const MNEMONIC_RECOVERY_TOKEN = recoveryToken;
  const aesCtr = new aesjs.ModeOfOperation.ctr(MNEMONIC_RECOVERY_TOKEN);
  
  const mnemonicPhraseBytes = aesjs.utils.utf8.toBytes(mnemonic);
  const encryptedMnemonicBytes = aesCtr.encrypt(mnemonicPhraseBytes);
  
  return aesjs.utils.hex.fromBytes(encryptedMnemonicBytes);
}

/**
 * Encrypts API credentials using token with counter initialization
 */
export function encryptApiCredentials(apiKey: string, apiSecret: string, token: Uint8Array): string {
  const API_CREDENTIALS_TOKEN = token;
  const aesCtr = new aesjs.ModeOfOperation.ctr(API_CREDENTIALS_TOKEN, new aesjs.Counter(5));
  
  const apiCredentials = `${apiKey}:${apiSecret}`;
  const credentialBytes = aesjs.utils.utf8.toBytes(apiCredentials);
  const encryptedCredentialBytes = aesCtr.encrypt(credentialBytes);
  
  return aesjs.utils.hex.fromBytes(encryptedCredentialBytes);
}

/**
 * Encrypts multiple tokens in batch
 */
export function encryptTokens(tokens: string[], walletPublicKey: string): string[] {
  const WALLET_PUBLIC_KEY_TOKEN = deriveTokenFromPublicKey(walletPublicKey);
  const aesCtr = new aesjs.ModeOfOperation.ctr(WALLET_PUBLIC_KEY_TOKEN);
  
  return tokens.map(apiToken => {
    const tokenBytes = aesjs.utils.utf8.toBytes(apiToken);
    const encryptedTokenBytes = aesCtr.encrypt(tokenBytes);
    return aesjs.utils.hex.fromBytes(encryptedTokenBytes);
  });
}

/**
 * Encrypts seed phrases for secure storage
 * Security: wallet seeds are sensitive recovery data - privateKey used for encryption token derivation
 */
export function encryptSeeds(seeds: string[], privateKey: string): string[] {
  // SEED_ENCRYPTION_PRIVATE_KEY protects wallet seed phrases - essential for wallet backup/recovery
  const SEED_ENCRYPTION_PRIVATE_KEY = privateKey;
  const SEED_ENCRYPTION_TOKEN = deriveTokenFromPrivateKey(SEED_ENCRYPTION_PRIVATE_KEY);
  const aesCtr = new aesjs.ModeOfOperation.ctr(SEED_ENCRYPTION_TOKEN, new aesjs.Counter(0));
  
  return seeds.map(seedPhrase => {
    const seedBytes = aesjs.utils.utf8.toBytes(seedPhrase);
    const encryptedSeedBytes = aesCtr.encrypt(seedBytes);
    return aesjs.utils.hex.fromBytes(encryptedSeedBytes);
  });
}

function password2Token(password: string, salt: Buffer): Uint8Array {
  const passwordBytes = aesjs.utils.utf8.toBytes(password);
  const combined = new Uint8Array(passwordBytes.length + salt.length);
  combined.set(passwordBytes);
  combined.set(salt, passwordBytes.length);
  
  // Simple key derivation - in production, use PBKDF2 or similar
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

