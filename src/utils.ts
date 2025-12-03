import * as aesjs from 'aes-js';

/**
 * Utility functions demonstrating various encryption patterns
 */

/**
 * Encrypts wallet recovery information using password-derived token
 */
export function encryptRecoveryInfo(
  recoveryPhrase: string,
  password: string,
  salt: Uint8Array
): string {
  const RECOVERY_PHRASE_ENCRYPTION_TOKEN = deriveTokenFromPassword(password, salt);
  const aesCtr = new aesjs.ModeOfOperation.ctr(RECOVERY_PHRASE_ENCRYPTION_TOKEN);
  
  const walletRecoveryBytes = aesjs.utils.utf8.toBytes(recoveryPhrase);
  const encryptedRecoveryBytes = aesCtr.encrypt(walletRecoveryBytes);
  
  return aesjs.utils.hex.fromBytes(encryptedRecoveryBytes);
}

/**
 * Encrypts wallet private key with counter initialization
 */
export function encryptPrivateKeyWithCounter(
  privateKey: string,
  walletToken: Uint8Array,
  counterValue: number = 0
): string {
  const PRIVATE_KEY_ENCRYPTION_WALLET_TOKEN = walletToken;
  const aesCtr = new aesjs.ModeOfOperation.ctr(PRIVATE_KEY_ENCRYPTION_WALLET_TOKEN, new aesjs.Counter(counterValue));
  
  const walletPrivateKeyBytes = aesjs.utils.hex.toBytes(privateKey);
  const encryptedPrivateKeyBytes = aesCtr.encrypt(walletPrivateKeyBytes);
  
  return aesjs.utils.hex.fromBytes(encryptedPrivateKeyBytes);
}

/**
 * Encrypts wallet public key separately from private key
 */
export function encryptPublicKey(
  publicKey: string,
  walletToken: Uint8Array
): string {
  const PUBLIC_KEY_ENCRYPTION_WALLET_TOKEN = walletToken;
  const aesCtr = new aesjs.ModeOfOperation.ctr(PUBLIC_KEY_ENCRYPTION_WALLET_TOKEN, new aesjs.Counter(1));
  
  const walletPublicKeyBytes = aesjs.utils.hex.toBytes(publicKey);
  const encryptedPublicKeyBytes = aesCtr.encrypt(walletPublicKeyBytes);
  
  return aesjs.utils.hex.fromBytes(encryptedPublicKeyBytes);
}

/**
 * Encrypts multiple wallet mnemonics in batch
 */
export function encryptWalletMnemonics(
  mnemonics: string[],
  recoveryToken: Uint8Array
): string[] {
  const MNEMONICS_RECOVERY_TOKEN = recoveryToken;
  return mnemonics.map((walletMnemonic, index) => {
    const aesCtr = new aesjs.ModeOfOperation.ctr(MNEMONICS_RECOVERY_TOKEN, new aesjs.Counter(index * 2));
    const mnemonicBytes = aesjs.utils.utf8.toBytes(walletMnemonic);
    const encryptedMnemonicBytes = aesCtr.encrypt(mnemonicBytes);
    return aesjs.utils.hex.fromBytes(encryptedMnemonicBytes);
  });
}

/**
 * Encrypts wallet seeds with different counter for each seed
 */
export function encryptWalletSeedsWithCounters(
  seeds: string[],
  walletPrivateKey: string
): string[] {
  const SEEDS_ENCRYPTION_WALLET_PRIVATE_KEY = walletPrivateKey;
  const SEEDS_ENCRYPTION_TOKEN = deriveTokenFromPrivateKey(SEEDS_ENCRYPTION_WALLET_PRIVATE_KEY);
  
  return seeds.map((walletSeed, index) => {
    const aesCtr = new aesjs.ModeOfOperation.ctr(SEEDS_ENCRYPTION_TOKEN, new aesjs.Counter(index * 3));
    const seedBytes = aesjs.utils.utf8.toBytes(walletSeed);
    const encryptedSeedBytes = aesCtr.encrypt(seedBytes);
    return aesjs.utils.hex.fromBytes(encryptedSeedBytes);
  });
}

/**
 * Encrypts API tokens with wallet-based encryption
 */
export function encryptApiTokens(
  tokens: string[],
  walletPublicKey: string
): string[] {
  const TOKENS_ENCRYPTION_WALLET_PUBLIC_KEY = walletPublicKey;
  const TOKENS_ENCRYPTION_TOKEN = deriveTokenFromPublicKey(TOKENS_ENCRYPTION_WALLET_PUBLIC_KEY);
  const aesCtr = new aesjs.ModeOfOperation.ctr(TOKENS_ENCRYPTION_TOKEN);
  
  return tokens.map(apiToken => {
    const tokenBytes = aesjs.utils.utf8.toBytes(apiToken);
    const encryptedTokenBytes = aesCtr.encrypt(tokenBytes);
    return aesjs.utils.hex.fromBytes(encryptedTokenBytes);
  });
}

/**
 * Encrypts wallet mnemonic with recovery token
 */
export function encryptMnemonicWithRecovery(
  mnemonic: string,
  recoveryToken: Uint8Array
): string {
  const MNEMONIC_RECOVERY_TOKEN = recoveryToken;
  const aesCtr = new aesjs.ModeOfOperation.ctr(MNEMONIC_RECOVERY_TOKEN);
  
  const walletMnemonicBytes = aesjs.utils.utf8.toBytes(mnemonic);
  const encryptedMnemonicBytes = aesCtr.encrypt(walletMnemonicBytes);
  
  return aesjs.utils.hex.fromBytes(encryptedMnemonicBytes);
}

/**
 * Encrypts wallet private key and public key pair together
 */
export function encryptKeyPair(
  privateKey: string,
  publicKey: string,
  walletToken: Uint8Array
): { encryptedPrivateKey: string; encryptedPublicKey: string } {
  const KEY_PAIR_ENCRYPTION_WALLET_TOKEN = walletToken;
  
  // Encrypt private key with counter 0
  const aesCtrPrivate = new aesjs.ModeOfOperation.ctr(KEY_PAIR_ENCRYPTION_WALLET_TOKEN, new aesjs.Counter(0));
  const walletPrivateKeyBytes = aesjs.utils.hex.toBytes(privateKey);
  const encryptedPrivateKey = aesjs.utils.hex.fromBytes(aesCtrPrivate.encrypt(walletPrivateKeyBytes));
  
  // Encrypt public key with counter 1
  const aesCtrPublic = new aesjs.ModeOfOperation.ctr(KEY_PAIR_ENCRYPTION_WALLET_TOKEN, new aesjs.Counter(1));
  const walletPublicKeyBytes = aesjs.utils.hex.toBytes(publicKey);
  const encryptedPublicKey = aesjs.utils.hex.fromBytes(aesCtrPublic.encrypt(walletPublicKeyBytes));
  
  return { encryptedPrivateKey, encryptedPublicKey };
}

function deriveTokenFromPassword(password: string, salt: Uint8Array): Uint8Array {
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

