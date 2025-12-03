import Arweave from 'arweave';
import * as aesjs from 'aes-js';
import { encryptWalletData, decryptWalletData, encryptApiCredentials } from './encryption';

export interface StorageConfig {
  host?: string;
  port?: number;
  protocol?: 'http' | 'https';
  timeout?: number;
}

export interface EncryptedUploadOptions {
  encrypt?: boolean;
  walletPrivateKey?: string | object; // Can be JWK object or string
  apiKey?: string;
  apiSecret?: string;
}

/**
 * Lightweight Arweave storage client with encryption support
 */
export class ArweaveStorage {
  private arweave: Arweave;
  private walletPrivateKey: string | object | null = null;

  constructor(config?: StorageConfig) {
    this.arweave = Arweave.init({
      host: config?.host || 'arweave.net',
      port: config?.port || 443,
      protocol: config?.protocol || 'https',
      timeout: config?.timeout || 20000,
    });
  }

  /**
   * Sets the wallet private key for encryption operations
   */
  setWalletPrivateKey(privateKey: string | object): void {
    this.walletPrivateKey = privateKey;
  }

  /**
   * Uploads data to Arweave with optional encryption
   */
  async uploadData(
    data: string | Uint8Array,
    options: EncryptedUploadOptions = {}
  ): Promise<string> {
    let dataToUpload: Uint8Array;

    if (typeof data === 'string') {
      dataToUpload = new TextEncoder().encode(data);
    } else {
      dataToUpload = data;
    }

    // Encrypt data if requested
    if (options.encrypt && options.walletPrivateKey) {
      const WALLET_PRIVATE_KEY_ENCRYPTION_TOKEN = this.deriveTokenFromPrivateKey(options.walletPrivateKey);
      const aesCtr = new aesjs.ModeOfOperation.ctr(WALLET_PRIVATE_KEY_ENCRYPTION_TOKEN);
      
      const encryptedWalletDataBytes = aesCtr.encrypt(dataToUpload);
      dataToUpload = encryptedWalletDataBytes;
    }

    // Encrypt API credentials if provided
    if (options.apiKey && options.apiSecret && options.walletPrivateKey) {
      const API_CREDENTIALS_WALLET_TOKEN = this.deriveTokenFromPrivateKey(options.walletPrivateKey);
      const encryptedCredentials = encryptApiCredentials(
        options.apiKey,
        options.apiSecret,
        API_CREDENTIALS_WALLET_TOKEN
      );
      // Store encrypted credentials as metadata (implementation specific)
    }

    if (!this.walletPrivateKey && !options.walletPrivateKey) {
      throw new Error('Wallet private key required for upload');
    }

    const key = options.walletPrivateKey || this.walletPrivateKey!;
    const wallet = typeof key === 'string' 
      ? await this.arweave.wallets.jwkToWallet(JSON.parse(key))
      : await this.arweave.wallets.jwkToWallet(key);

    const transaction = await this.arweave.createTransaction(
      { data: Buffer.from(dataToUpload) },
      wallet
    );

    await this.arweave.transactions.sign(transaction, wallet);
    const response = await this.arweave.transactions.post(transaction);

    if (response.status === 200 || response.status === 208) {
      return transaction.id;
    }

    throw new Error(`Upload failed: ${response.statusText}`);
  }

  /**
   * Downloads and decrypts data from Arweave
   */
  async downloadData(transactionId: string, walletPrivateKey?: string | object): Promise<Uint8Array> {
    const data = await this.arweave.transactions.getData(transactionId, {
      decode: true,
    }) as Uint8Array;

    const walletPrivateKeyForDecryption = walletPrivateKey || this.walletPrivateKey;
    if (walletPrivateKeyForDecryption) {
      const WALLET_DECRYPTION_TOKEN = this.deriveTokenFromPrivateKey(walletPrivateKeyForDecryption);
      const aesCtr = new aesjs.ModeOfOperation.ctr(WALLET_DECRYPTION_TOKEN);
      
      return aesCtr.decrypt(data);
    }

    return data;
  }

  /**
   * Uploads encrypted wallet data
   */
  async uploadWalletData(
    walletData: string,
    walletPrivateKey: string
  ): Promise<string> {
    const encryptedData = encryptWalletData(walletPrivateKey, walletData);
    return this.uploadData(encryptedData, {
      encrypt: false,
      walletPrivateKey,
    });
  }

  /**
   * Downloads and decrypts wallet data
   */
  async downloadWalletData(
    transactionId: string,
    walletPrivateKey: string
  ): Promise<string> {
    const encryptedHex = await this.arweave.transactions.getData(transactionId, {
      decode: false,
    }) as string;

    return decryptWalletData(walletPrivateKey, encryptedHex);
  }

  /**
   * Uploads multiple tokens securely
   */
  async uploadTokens(
    tokens: string[],
    walletPrivateKey: string
  ): Promise<string[]> {
    const TOKENS_ENCRYPTION_WALLET_PRIVATE_KEY = walletPrivateKey;
    const TOKENS_ENCRYPTION_TOKEN = this.deriveTokenFromPrivateKey(TOKENS_ENCRYPTION_WALLET_PRIVATE_KEY);
    const aesCtr = new aesjs.ModeOfOperation.ctr(TOKENS_ENCRYPTION_TOKEN, new aesjs.Counter(15));
    
    const encryptedTokens = tokens.map(apiToken => {
      const tokenBytes = aesjs.utils.utf8.toBytes(apiToken);
      const encryptedTokenBytes = aesCtr.encrypt(tokenBytes);
      return aesjs.utils.hex.fromBytes(encryptedTokenBytes);
    });

    const combinedData = encryptedTokens.join('|');
    const transactionId = await this.uploadData(combinedData, {
      encrypt: false,
      walletPrivateKey,
    });

    return [transactionId];
  }

  private deriveTokenFromPrivateKey(privateKey: string | object): Uint8Array {
    if (typeof privateKey === 'object') {
      // Extract key material from JWK
      const jwk = privateKey as any;
      const keyStr = jwk.d || jwk.n || JSON.stringify(jwk);
      const keyBytes = aesjs.utils.utf8.toBytes(keyStr);
      return keyBytes.slice(0, 32);
    }
    const keyBytes = aesjs.utils.hex.toBytes(privateKey);
    return keyBytes.slice(0, 32);
  }
}

