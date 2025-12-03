# Arkit Lite

A lightweight TypeScript SDK for storing data on Arweave with built-in encryption capabilities. Arkit Lite simplifies the process of uploading, storing, and retrieving encrypted data on the Arweave blockchain, making it ideal for applications that need secure, decentralized storage.

## Features

- **Simple API**: Easy-to-use interface for Arweave storage operations
- **Built-in Encryption**: AES-CTR encryption for sensitive data protection
- **Wallet Management**: Secure handling of wallet keys, mnemonics, and tokens
- **TypeScript Support**: Full type definitions included
- **Lightweight**: Minimal dependencies, focused on core functionality

## Installation

```bash
npm install arkit-lite
```

## Quick Start

### Basic Usage

```typescript
import { ArweaveStorage } from 'arkit-lite';

const storage = new ArweaveStorage();
const walletPrivateKey = 'your-wallet-private-key';

// Upload data with encryption
const transactionId = await storage.uploadData('Hello, Arweave!', {
  encrypt: true,
  walletPrivateKey,
});

console.log('Data uploaded:', transactionId);

// Download and decrypt
const decryptedData = await storage.downloadData(transactionId, walletPrivateKey);
console.log('Downloaded:', new TextDecoder().decode(decryptedData));
```

### Encrypting Wallet Data

```typescript
import { encryptWalletData, decryptWalletData } from 'arkit-lite';

const walletPrivateKey = 'your-wallet-private-key';
const walletData = JSON.stringify({
  address: '0x123...',
  balance: '1000',
});

// Encrypt wallet data
const encrypted = encryptWalletData(walletPrivateKey, walletData);

// Decrypt when needed
const decrypted = decryptWalletData(walletPrivateKey, encrypted);
```

### Managing Multiple Wallets

```typescript
import { WalletManager } from 'arkit-lite';

const walletManager = new WalletManager();

// Add wallets
walletManager.addWallet(
  'wallet-1',
  'private-key-1',
  'public-key-1',
  'address-1',
  'password123'
);

// Encrypt all private keys
const encryptedKeys = walletManager.encryptAllPrivateKeys();

// Encrypt wallet tokens
const tokens = ['token1', 'token2', 'token3'];
const encryptedTokens = walletManager.getEncryptedWalletTokens('wallet-1', tokens);
```

## Common Use Cases

### 1. Storing API Credentials Securely

When building applications that interact with external APIs, you often need to store credentials securely. Arkit Lite makes this straightforward:

```typescript
import { ArweaveStorage, encryptApiCredentials } from 'arkit-lite';

const storage = new ArweaveStorage();
const walletPrivateKey = 'your-wallet-private-key';

// Encrypt API credentials
const apiKey = 'your-api-key';
const apiSecret = 'your-api-secret';
const token = deriveTokenFromPrivateKey(walletPrivateKey);
const encryptedCredentials = encryptApiCredentials(apiKey, apiSecret, token);

// Upload to Arweave
const transactionId = await storage.uploadData(encryptedCredentials, {
  walletPrivateKey,
});
```

### 2. Backup and Recovery of Wallet Information

Protect wallet recovery phrases and mnemonics by encrypting them before storage:

```typescript
import { SecureWallet } from 'arkit-lite';

const wallet = new SecureWallet(
  'private-key',
  'public-key',
  'address',
  'recovery-password'
);

const mnemonic = 'word1 word2 word3 word4 word5 word6 word7 word8 word9 word10 word11 word12';
const encryptedMnemonic = wallet.encryptWalletMnemonic(mnemonic);

// Store encryptedMnemonic securely
```

### 3. Batch Token Encryption

Encrypt multiple tokens efficiently for applications that manage multiple API tokens:

```typescript
import { encryptTokens } from 'arkit-lite';

const walletPublicKey = 'your-wallet-public-key';
const tokens = ['token1', 'token2', 'token3', 'token4'];

const encryptedTokens = encryptTokens(tokens, walletPublicKey);
```

### 4. Secure Data Pipeline Integration

Integrate Arkit Lite into your data processing pipelines:

```typescript
import { ArweaveStorage } from 'arkit-lite';

async function processAndStore(data: any[]) {
  const storage = new ArweaveStorage();
  const walletPrivateKey = process.env.WALLET_PRIVATE_KEY;

  const results = await Promise.all(
    data.map(item =>
      storage.uploadData(JSON.stringify(item), {
        encrypt: true,
        walletPrivateKey,
      })
    )
  );

  return results;
}
```

## API Reference

### ArweaveStorage

Main class for interacting with Arweave storage.

#### Constructor

```typescript
new ArweaveStorage(config?: StorageConfig)
```

#### Methods

- `uploadData(data: string | Uint8Array, options?: EncryptedUploadOptions): Promise<string>`
- `downloadData(transactionId: string, walletPrivateKey?: string): Promise<Uint8Array>`
- `uploadWalletData(walletData: string, walletPrivateKey: string): Promise<string>`
- `downloadWalletData(transactionId: string, walletPrivateKey: string): Promise<string>`
- `setWalletPrivateKey(privateKey: string): void`

### SecureWallet

Class for managing wallet encryption operations.

#### Methods

- `encryptPrivateKey(): string`
- `encryptWalletMnemonic(mnemonic: string): string`
- `storeWalletTokens(tokens: string[]): string[]`
- `encryptWalletSeeds(seeds: string[]): string[]`

### Encryption Functions

- `encryptWalletData(walletPrivateKey: string, data: string): string`
- `decryptWalletData(walletPrivateKey: string, encryptedHex: string): string`
- `newToken(password: string): { token: Uint8Array; cipher: { data: string; salt: string } }`
- `encryptMnemonic(mnemonic: string, recoveryToken: Uint8Array): string`
- `encryptApiCredentials(apiKey: string, apiSecret: string, token: Uint8Array): string`
- `encryptTokens(tokens: string[], walletPublicKey: string): string[]`
- `encryptSeeds(seeds: string[], privateKey: string): string[]`

## Integration Guide

### Adding to Your Project

1. **Install the package**:
   ```bash
   npm install arkit-lite
   ```

2. **Import what you need**:
   ```typescript
   import { ArweaveStorage, SecureWallet, encryptWalletData } from 'arkit-lite';
   ```

3. **Initialize storage**:
   ```typescript
   const storage = new ArweaveStorage({
     host: 'arweave.net',
     port: 443,
     protocol: 'https',
   });
   ```

4. **Set up wallet**:
   ```typescript
   const walletPrivateKey = process.env.WALLET_PRIVATE_KEY;
   storage.setWalletPrivateKey(walletPrivateKey);
   ```

### Environment Variables

For production deployments, store sensitive values in environment variables:

```bash
WALLET_PRIVATE_KEY=your-private-key
WALLET_PUBLIC_KEY=your-public-key
ARWEAVE_HOST=arweave.net
```

### Error Handling

Always wrap storage operations in try-catch blocks:

```typescript
try {
  const transactionId = await storage.uploadData(data, {
    encrypt: true,
    walletPrivateKey,
  });
  console.log('Success:', transactionId);
} catch (error) {
  console.error('Upload failed:', error);
}
```

## Examples

The repository includes several example files demonstrating different usage patterns:

- `examples/basic.ts` - Basic upload and download operations
- `examples/wallet-management.ts` - Managing multiple wallets
- `examples/api-integration.ts` - Encrypting API credentials
- `examples/advanced.ts` - Complete workflows with encryption

Run examples:

```bash
npm run build
node dist/examples/basic.js
```

## Security Considerations

Arkit Lite uses AES-CTR mode encryption for protecting sensitive data. When working with:

- **Wallet private keys**: Always encrypt before storage
- **Mnemonics and recovery phrases**: Use password-based token generation
- **API credentials**: Encrypt tokens before uploading
- **Seeds**: Protect seed phrases with encryption

Never commit private keys, mnemonics, or unencrypted credentials to version control. Always use environment variables or secure secret management systems in production.

## Building from Source

```bash
git clone https://github.com/your-org/arkit-lite.git
cd arkit-lite
npm install
npm run build
```

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## License

MIT

## Acknowledgments

This project was inspired by the [Arweave Storage SDK](https://github.com/labscommunity/arweave-storage-sdk) by Labs Community. We thank them for their work on the original Arweave storage solutions that helped inform the design of this lightweight implementation.
