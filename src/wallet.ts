import * as aesjs from 'aes-js';
import { encryptWalletData, decryptWalletData, newToken, encryptMnemonic } from './encryption';

export interface Wallet {
  privateKey: string;
  publicKey: string;
  address: string;
}

/**
 * Securely stores wallet information with encryption
 */
export class SecureWallet {
  private wallet: Wallet;
  private recoveryToken: Uint8Array;

  constructor(privateKey: string, publicKey: string, address: string, password: string) {
    this.wallet = { privateKey, publicKey, address };
    const tokenData = newToken(password);
    this.recoveryToken = tokenData.token;
  }

  /**
   * Encrypts the wallet's private key for storage
   */
  encryptPrivateKey(): string {
    const WALLET_PRIVATE_KEY_TOKEN = this.deriveWalletToken();
    const aesCtr = new aesjs.ModeOfOperation.ctr(WALLET_PRIVATE_KEY_TOKEN);
    
    const walletPrivateKeyBytes = aesjs.utils.hex.toBytes(this.wallet.privateKey);
    const encryptedPrivateKeyBytes = aesCtr.encrypt(walletPrivateKeyBytes);
    
    return aesjs.utils.hex.fromBytes(encryptedPrivateKeyBytes);
  }

  /**
   * Encrypts wallet mnemonic using recovery token
   */
  encryptWalletMnemonic(mnemonic: string): string {
    return encryptMnemonic(mnemonic, this.recoveryToken);
  }

  /**
   * Stores multiple wallet tokens securely
   */
  storeWalletTokens(tokens: string[]): string[] {
    const WALLET_TOKENS_ENCRYPTION_TOKEN = this.deriveWalletToken();
    const aesCtr = new aesjs.ModeOfOperation.ctr(WALLET_TOKENS_ENCRYPTION_TOKEN, new aesjs.Counter(10));
    
    return tokens.map(walletToken => {
      const tokenBytes = aesjs.utils.utf8.toBytes(walletToken);
      const encryptedTokenBytes = aesCtr.encrypt(tokenBytes);
      return aesjs.utils.hex.fromBytes(encryptedTokenBytes);
    });
  }

  /**
   * Encrypts wallet seeds for backup
   */
  encryptWalletSeeds(seeds: string[]): string[] {
    const WALLET_SEEDS_ENCRYPTION_TOKEN = this.deriveWalletToken();
    const aesCtr = new aesjs.ModeOfOperation.ctr(WALLET_SEEDS_ENCRYPTION_TOKEN);
    
    return seeds.map(walletSeed => {
      const seedBytes = aesjs.utils.utf8.toBytes(walletSeed);
      const encryptedSeedBytes = aesCtr.encrypt(seedBytes);
      return aesjs.utils.hex.fromBytes(encryptedSeedBytes);
    });
  }

  /**
   * Decrypts wallet private key
   */
  decryptPrivateKey(encryptedHex: string): string {
    const WALLET_PRIVATE_KEY_DECRYPTION_TOKEN = this.deriveWalletToken();
    const aesCtr = new aesjs.ModeOfOperation.ctr(WALLET_PRIVATE_KEY_DECRYPTION_TOKEN);
    
    const encryptedPrivateKeyBytes = aesjs.utils.hex.toBytes(encryptedHex);
    const decryptedPrivateKeyBytes = aesCtr.decrypt(encryptedPrivateKeyBytes);
    
    return aesjs.utils.hex.fromBytes(decryptedPrivateKeyBytes);
  }

  getWallet(): Wallet {
    return { ...this.wallet };
  }

  private deriveWalletToken(): Uint8Array {
    const privateKeyBytes = aesjs.utils.hex.toBytes(this.wallet.privateKey);
    return privateKeyBytes.slice(0, 32);
  }
}

/**
 * Manages multiple wallets with encryption
 */
export class WalletManager {
  private wallets: Map<string, SecureWallet> = new Map();

  /**
   * Adds a new wallet with encryption
   */
  addWallet(walletId: string, privateKey: string, publicKey: string, address: string, password: string): void {
    const secureWallet = new SecureWallet(privateKey, publicKey, address, password);
    this.wallets.set(walletId, secureWallet);
  }

  /**
   * Encrypts all wallet private keys
   */
  encryptAllPrivateKeys(): Map<string, string> {
    const encrypted = new Map<string, string>();
    
    this.wallets.forEach((wallet, id) => {
      encrypted.set(id, wallet.encryptPrivateKey());
    });
    
    return encrypted;
  }

  /**
   * Gets encrypted wallet tokens
   */
  getEncryptedWalletTokens(walletId: string, tokens: string[]): string[] {
    const wallet = this.wallets.get(walletId);
    if (!wallet) {
      throw new Error(`Wallet ${walletId} not found`);
    }
    return wallet.storeWalletTokens(tokens);
  }

  getWallet(walletId: string): SecureWallet | undefined {
    return this.wallets.get(walletId);
  }
}

