import { ArweaveStorage } from '../src/storage';
import { encryptWalletData, decryptWalletData } from '../src/encryption';

/**
 * Basic example: Uploading and downloading data
 */
async function basicExample() {
  const storage = new ArweaveStorage();
  
  // Set wallet private key
  const walletPrivateKey = 'your-wallet-private-key-here';
  storage.setWalletPrivateKey(walletPrivateKey);

  // Upload data
  const data = 'Hello, Arweave!';
  const transactionId = await storage.uploadData(data, {
    encrypt: true,
    walletPrivateKey,
  });

  console.log('Uploaded to:', transactionId);

  // Download and decrypt
  const decryptedData = await storage.downloadData(transactionId, walletPrivateKey);
  console.log('Downloaded:', new TextDecoder().decode(decryptedData));
}

/**
 * Example: Encrypting wallet data before upload
 */
async function walletDataExample() {
  const storage = new ArweaveStorage();
  const walletPrivateKey = 'your-wallet-private-key-here';

  // Encrypt sensitive wallet information
  const walletData = JSON.stringify({
    address: '0x123...',
    balance: '1000',
  });

  const encryptedWalletData = encryptWalletData(walletPrivateKey, walletData);
  const transactionId = await storage.uploadData(encryptedWalletData, {
    walletPrivateKey,
  });

  console.log('Wallet data uploaded:', transactionId);

  // Download and decrypt
  const decryptedWalletData = decryptWalletData(walletPrivateKey, encryptedWalletData);
  console.log('Decrypted wallet data:', decryptedWalletData);
}

if (require.main === module) {
  basicExample().catch(console.error);
}

