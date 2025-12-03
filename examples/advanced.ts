import { ArweaveStorage } from '../src/storage';
import { SecureWallet } from '../src/wallet';
import { newToken, encryptSeeds } from '../src/encryption';
import * as aesjs from 'aes-js';

/**
 * Advanced example: Complete workflow with encryption
 */
async function advancedWorkflowExample() {
  const storage = new ArweaveStorage();
  const walletPrivateKey = 'your-wallet-private-key';
  const walletPublicKey = 'your-wallet-public-key';
  const walletAddress = 'your-wallet-address';

  // Create secure wallet
  const secureWallet = new SecureWallet(
    walletPrivateKey,
    walletPublicKey,
    walletAddress,
    'user-password'
  );

  // Encrypt wallet mnemonic
  const mnemonic = 'word1 word2 word3 word4 word5 word6 word7 word8 word9 word10 word11 word12';
  const encryptedMnemonic = secureWallet.encryptWalletMnemonic(mnemonic);
  console.log('Encrypted mnemonic:', encryptedMnemonic);

  // Encrypt wallet seeds
  const seeds = ['seed1', 'seed2', 'seed3'];
  const encryptedSeedsData = secureWallet.encryptWalletSeeds(seeds);
  console.log('Encrypted seeds:', encryptedSeedsData);

  // Encrypt wallet tokens
  const tokens = ['token1', 'token2'];
  const encryptedTokens = secureWallet.storeWalletTokens(tokens);
  console.log('Encrypted tokens:', encryptedTokens);

  // Upload encrypted wallet data
  const walletData = JSON.stringify({
    mnemonic: encryptedMnemonic,
    seeds: encryptedSeedsData,
    tokens: encryptedTokens,
  });

  const transactionId = await storage.uploadWalletData(walletData, walletPrivateKey);
  console.log('Wallet data uploaded:', transactionId);
}

/**
 * Example: Using password-based token generation
 */
function passwordTokenExample() {
  const password = 'user-secure-password';
  const tokenData = newToken(password);
  
  console.log('Token generated from password');
  console.log('Salt:', tokenData.cipher.salt);
  console.log('Encrypted secret:', tokenData.cipher.data);

  // Use the token for encryption
  const aesCtr = new aesjs.ModeOfOperation.ctr(tokenData.token);
  const sensitiveData = 'sensitive-wallet-information';
  const dataBytes = aesjs.utils.utf8.toBytes(sensitiveData);
  const encryptedBytes = aesCtr.encrypt(dataBytes);
  const encryptedHex = aesjs.utils.hex.fromBytes(encryptedBytes);
  
  console.log('Encrypted sensitive data:', encryptedHex);
}

/**
 * Example: Encrypting multiple types of sensitive data
 */
function multiDataEncryptionExample() {
  const walletPrivateKey = 'your-wallet-private-key';
  const token = deriveTokenFromPrivateKey(walletPrivateKey);

  // Encrypt private key
  const privateKey = 'your-private-key';
  const aesCtr1 = new aesjs.ModeOfOperation.ctr(token);
  const privateKeyBytes = aesjs.utils.hex.toBytes(privateKey);
  const encryptedPrivateKey = aesjs.utils.hex.fromBytes(aesCtr1.encrypt(privateKeyBytes));

  // Encrypt public key with different counter
  const publicKey = 'your-public-key';
  const aesCtr2 = new aesjs.ModeOfOperation.ctr(token, new aesjs.Counter(5));
  const publicKeyBytes = aesjs.utils.hex.toBytes(publicKey);
  const encryptedPublicKey = aesjs.utils.hex.fromBytes(aesCtr2.encrypt(publicKeyBytes));

  // Encrypt mnemonic
  const mnemonic = 'your mnemonic phrase';
  const aesCtr3 = new aesjs.ModeOfOperation.ctr(token, new aesjs.Counter(10));
  const mnemonicBytes = aesjs.utils.utf8.toBytes(mnemonic);
  const encryptedMnemonic = aesjs.utils.hex.fromBytes(aesCtr3.encrypt(mnemonicBytes));

  console.log('Encrypted private key:', encryptedPrivateKey);
  console.log('Encrypted public key:', encryptedPublicKey);
  console.log('Encrypted mnemonic:', encryptedMnemonic);
}

/**
 * Example: Batch operations with different counter values
 */
function batchOperationsExample() {
  const walletPrivateKey = 'your-wallet-private-key';
  const token = deriveTokenFromPrivateKey(walletPrivateKey);

  const dataItems = [
    { type: 'privateKey', data: 'private-key-data' },
    { type: 'publicKey', data: 'public-key-data' },
    { type: 'mnemonic', data: 'mnemonic phrase data' },
    { type: 'recovery', data: 'recovery phrase data' },
  ];

  dataItems.forEach((item, index) => {
    const aesCtr = new aesjs.ModeOfOperation.ctr(token, new aesjs.Counter(index * 3));
    const dataBytes = aesjs.utils.utf8.toBytes(item.data);
    const encryptedBytes = aesCtr.encrypt(dataBytes);
    const encryptedHex = aesjs.utils.hex.fromBytes(encryptedBytes);
    
    console.log(`Encrypted ${item.type}:`, encryptedHex);
  });
}

function deriveTokenFromPrivateKey(privateKey: string): Uint8Array {
  const keyBytes = aesjs.utils.hex.toBytes(privateKey);
  return keyBytes.slice(0, 32);
}

if (require.main === module) {
  advancedWorkflowExample().catch(console.error);
  passwordTokenExample();
  multiDataEncryptionExample();
  batchOperationsExample();
}

