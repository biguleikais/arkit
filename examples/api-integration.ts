import { ArweaveStorage } from '../src/storage';
import { encryptApiCredentials, encryptTokens } from '../src/encryption';
import * as aesjs from 'aes-js';

/**
 * Example: Encrypting API credentials before storage
 */
async function apiCredentialsExample() {
  const storage = new ArweaveStorage();
  const walletPrivateKey = 'your-wallet-private-key';
  const walletPublicKey = 'your-wallet-public-key';

  // Encrypt API credentials
  const apiKey = 'your-api-key';
  const apiSecret = 'your-api-secret';
  
  const token = deriveTokenFromPrivateKey(walletPrivateKey);
  const encryptedCredentials = encryptApiCredentials(apiKey, apiSecret, token);
  
  console.log('Encrypted API credentials:', encryptedCredentials);

  // Upload encrypted credentials
  const transactionId = await storage.uploadData(encryptedCredentials, {
    walletPrivateKey,
  });

  console.log('Credentials uploaded:', transactionId);
}

/**
 * Example: Batch encrypting multiple tokens
 */
function batchTokenEncryptionExample() {
  const walletPublicKey = 'your-wallet-public-key';
  const tokens = ['token1', 'token2', 'token3', 'token4'];

  const encryptedTokens = encryptTokens(tokens, walletPublicKey);
  console.log('Batch encrypted tokens:', encryptedTokens);
}

/**
 * Example: Encrypting recovery phrases
 */
function recoveryExample() {
  const walletPrivateKey = 'your-wallet-private-key';
  const recoveryPhrase = 'recovery phrase words here';
  
  const token = deriveTokenFromPrivateKey(walletPrivateKey);
  const aesCtr = new aesjs.ModeOfOperation.ctr(token);
  
  const recoveryBytes = aesjs.utils.utf8.toBytes(recoveryPhrase);
  const encryptedRecovery = aesCtr.encrypt(recoveryBytes);
  const encryptedHex = aesjs.utils.hex.fromBytes(encryptedRecovery);
  
  console.log('Encrypted recovery phrase:', encryptedHex);
}

/**
 * Example: Encrypting public and private key pairs
 */
function keyPairEncryptionExample() {
  const walletPrivateKey = 'your-wallet-private-key';
  const publicKey = 'your-public-key';
  const privateKey = 'your-private-key';
  
  const token = deriveTokenFromPrivateKey(walletPrivateKey);
  const aesCtr = new aesjs.ModeOfOperation.ctr(token, new aesjs.Counter(20));
  
  // Encrypt private key
  const privateKeyBytes = aesjs.utils.hex.toBytes(privateKey);
  const encryptedPrivateKey = aesCtr.encrypt(privateKeyBytes);
  const encryptedPrivateKeyHex = aesjs.utils.hex.fromBytes(encryptedPrivateKey);
  
  // Encrypt public key
  const publicKeyBytes = aesjs.utils.hex.toBytes(publicKey);
  const encryptedPublicKey = aesCtr.encrypt(publicKeyBytes);
  const encryptedPublicKeyHex = aesjs.utils.hex.fromBytes(encryptedPublicKey);
  
  console.log('Encrypted private key:', encryptedPrivateKeyHex);
  console.log('Encrypted public key:', encryptedPublicKeyHex);
}

function deriveTokenFromPrivateKey(privateKey: string): Uint8Array {
  const keyBytes = aesjs.utils.hex.toBytes(privateKey);
  return keyBytes.slice(0, 32);
}

if (require.main === module) {
  apiCredentialsExample().catch(console.error);
  batchTokenEncryptionExample();
  recoveryExample();
  keyPairEncryptionExample();
}

