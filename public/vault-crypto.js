/**
 * Zero-Knowledge Emergency Vault Crypto (Web Crypto API — zero dependencies).
 *
 * Format: monitor-emergency-vault-v1
 * KDF:    PBKDF2-SHA256 (600,000 iterations, 16-byte random salt)
 * Cipher: AES-256-GCM (12-byte random IV, ciphertext || 16-byte authTag)
 *
 * Fully interoperable with Node.js crypto.pbkdf2Sync + createCipheriv('aes-256-gcm').
 */

export const VAULT_FORMAT = 'monitor-emergency-vault-v1';
export const LOCAL_VAULT_FORMAT = 'monitor-emergency-local-v1';
export const VAULT_KDF = 'PBKDF2-SHA256';
export const VAULT_ITERATIONS = 600000;
export const VAULT_CIPHER = 'AES-256-GCM';
export const MIN_PASSPHRASE_LENGTH = 12;
export const MIN_LOCAL_PASSPHRASE_LENGTH = 8;

function getSubtle() {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('Web Crypto API is unavailable. Open Emergency Portal over HTTPS or localhost.');
  }
  return subtle;
}

function bytesToBase64(bytes) {
  if (typeof Buffer !== 'undefined' && typeof window === 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  const chunkSize = 0x8000;
  let binary = '';
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode.apply(null, chunk);
  }
  return btoa(binary);
}

function base64ToBytes(b64) {
  if (typeof b64 !== 'string' || !b64.trim()) {
    throw new Error('Invalid base64 data in vault file.');
  }
  if (typeof Buffer !== 'undefined' && typeof window === 'undefined') {
    return new Uint8Array(Buffer.from(b64, 'base64'));
  }
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function deriveAesKey(passphrase, saltBytes, iterations, usages) {
  const subtle = getSubtle();
  const encoder = new TextEncoder();
  const baseKey = await subtle.importKey(
    'raw',
    encoder.encode(passphrase),
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  );
  return subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: saltBytes,
      iterations,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    usages
  );
}

export function normalizeImportedServers(rawServers, makeIdFn) {
  if (!Array.isArray(rawServers)) return [];
  const makeId = typeof makeIdFn === 'function'
    ? makeIdFn
    : () => `${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`;

  const cleaned = [];
  for (const item of rawServers) {
    if (!item || typeof item !== 'object') continue;
    const host = String(item.host || '').trim();
    const username = String(item.username || '').trim();
    if (!host || !username) continue;

    const rawPort = Number(item.port);
    const port = Number.isInteger(rawPort) && rawPort >= 1 && rawPort <= 65535 ? rawPort : 22;
    const isKeyAuth =
      item.authType === 'key' ||
      item.authType === 'privateKey' ||
      (!item.password && Boolean(item.privateKey));
    const authType = isKeyAuth ? 'key' : 'password';
    const label = String(item.label || item.name || `${username}@${host}`).trim();

    cleaned.push({
      id: makeId(),
      label: label || `${username}@${host}`,
      host,
      port,
      username,
      authType,
      password: authType === 'password' ? String(item.password || '') : '',
      privateKey: authType === 'key' ? String(item.privateKey || '') : '',
      passphrase: authType === 'key' ? String(item.passphrase || '') : '',
      hostKeyFingerprint: typeof item.hostKeyFingerprint === 'string' ? item.hostKeyFingerprint.trim().slice(0, 128) : '',
    });
  }
  return cleaned;
}

export async function encryptEmergencyVault({ servers = [], aiConfig = null }, passphrase) {
  if (typeof passphrase !== 'string' || passphrase.length < MIN_PASSPHRASE_LENGTH) {
    throw new Error(`Passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters.`);
  }

  const subtle = getSubtle();
  const exportedAt = new Date().toISOString();

  const sanitizedServers = (Array.isArray(servers) ? servers : [])
    .filter((s) => s && typeof s === 'object' && String(s.host || '').trim())
    .map((s) => {
      const host = String(s.host || '').trim();
      const username = String(s.username || 'root').trim() || 'root';
      const rawPort = Number(s.port);
      const port = Number.isInteger(rawPort) && rawPort >= 1 && rawPort <= 65535 ? rawPort : 22;
      const isKeyAuth =
        s.authType === 'key' ||
        s.authType === 'privateKey' ||
        (!s.password && Boolean(s.privateKey));
      const authType = isKeyAuth ? 'key' : 'password';
      return {
        label: String(s.label || s.name || `${username}@${host}`).trim(),
        host,
        port,
        username,
        authType,
        password: authType === 'password' ? String(s.password || '') : '',
        privateKey: authType === 'key' ? String(s.privateKey || '') : '',
        passphrase: authType === 'key' ? String(s.passphrase || '') : '',
        ...(typeof s.hostKeyFingerprint === 'string' && s.hostKeyFingerprint.trim()
          ? { hostKeyFingerprint: s.hostKeyFingerprint.trim().slice(0, 128) }
          : {}),
      };
    });

  const cleanAi = aiConfig && typeof aiConfig === 'object'
    ? {
        apiKey: String(aiConfig.apiKey || '').trim(),
        baseUrl: String(aiConfig.baseUrl || '').trim(),
        model: String(aiConfig.model || '').trim(),
        allowEdit: aiConfig.allowEdit !== false,
      }
    : null;

  const payload = {
    version: 1,
    exportedAt,
    servers: sanitizedServers,
    aiConfig: cleanAi,
  };

  const salt = new Uint8Array(16);
  const iv = new Uint8Array(12);
  globalThis.crypto.getRandomValues(salt);
  globalThis.crypto.getRandomValues(iv);

  const key = await deriveAesKey(passphrase, salt, VAULT_ITERATIONS, ['encrypt']);
  const plaintextBytes = new TextEncoder().encode(JSON.stringify(payload));
  const encryptedBuffer = await subtle.encrypt({ name: 'AES-GCM', iv }, key, plaintextBytes);

  return {
    format: VAULT_FORMAT,
    kdf: VAULT_KDF,
    iterations: VAULT_ITERATIONS,
    cipher: VAULT_CIPHER,
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(encryptedBuffer)),
    exportedAt,
  };
}

export async function decryptEmergencyVault(vaultInput, passphrase) {
  if (typeof passphrase !== 'string' || !passphrase) {
    throw new Error('Passphrase is required to decrypt the vault.');
  }

  let vault = vaultInput;
  if (typeof vaultInput === 'string') {
    try {
      vault = JSON.parse(vaultInput);
    } catch {
      throw new Error('Invalid JSON file. Expected a .monvault.json emergency vault.');
    }
  }

  if (!vault || typeof vault !== 'object') {
    throw new Error('Invalid vault file structure.');
  }
  if (vault.format !== VAULT_FORMAT) {
    throw new Error('Unsupported vault format. Export an Emergency Vault (.monvault.json) from Monitor or Emergency Portal.');
  }
  if (vault.kdf !== VAULT_KDF || vault.cipher !== VAULT_CIPHER) {
    throw new Error('Unsupported vault encryption parameters.');
  }

  const iterations = Number(vault.iterations);
  if (!Number.isInteger(iterations) || iterations < 100000 || iterations > 5000000) {
    throw new Error('Invalid PBKDF2 iteration count in vault.');
  }

  const salt = base64ToBytes(vault.salt);
  const iv = base64ToBytes(vault.iv);
  const ciphertext = base64ToBytes(vault.ciphertext);

  if (salt.length < 16 || iv.length !== 12 || ciphertext.length < 17) {
    throw new Error('Corrupted vault cryptographic parameters.');
  }

  const subtle = getSubtle();
  const key = await deriveAesKey(passphrase, salt, iterations, ['decrypt']);

  let decryptedBuffer;
  try {
    decryptedBuffer = await subtle.decrypt({ name: 'AES-GCM', iv }, key, ciphertext);
  } catch {
    throw new Error('Wrong passphrase or corrupted vault file.');
  }

  let payload;
  try {
    const text = new TextDecoder().decode(decryptedBuffer);
    payload = JSON.parse(text);
  } catch {
    throw new Error('Decrypted vault payload is not valid JSON.');
  }

  if (!payload || typeof payload !== 'object' || !Array.isArray(payload.servers)) {
    throw new Error('Vault payload is missing a valid servers list.');
  }

  return {
    version: payload.version || 1,
    exportedAt: payload.exportedAt || vault.exportedAt || null,
    servers: payload.servers,
    aiConfig: payload.aiConfig && typeof payload.aiConfig === 'object' ? payload.aiConfig : null,
  };
}

export async function createLocalVaultSession(passphrase, { minLength = MIN_LOCAL_PASSPHRASE_LENGTH } = {}) {
  if (typeof passphrase !== 'string' || passphrase.length < minLength) {
    throw new Error(`Passphrase must be at least ${minLength} characters.`);
  }
  const salt = new Uint8Array(16);
  globalThis.crypto.getRandomValues(salt);
  const key = await deriveAesKey(passphrase, salt, VAULT_ITERATIONS, ['encrypt', 'decrypt']);
  return {
    key,
    saltB64: bytesToBase64(salt),
    iterations: VAULT_ITERATIONS,
  };
}

export async function encryptLocalVault({ servers = [], aiConfig = null }, session) {
  if (!session?.key || !session?.saltB64) {
    throw new Error('Local vault is locked.');
  }
  const subtle = getSubtle();
  const iv = new Uint8Array(12);
  globalThis.crypto.getRandomValues(iv);
  const updatedAt = new Date().toISOString();

  const payload = {
    version: 1,
    updatedAt,
    servers: Array.isArray(servers) ? servers : [],
    aiConfig: aiConfig && typeof aiConfig === 'object' ? aiConfig : null,
  };

  const plaintextBytes = new TextEncoder().encode(JSON.stringify(payload));
  const encryptedBuffer = await subtle.encrypt({ name: 'AES-GCM', iv }, session.key, plaintextBytes);

  return {
    format: LOCAL_VAULT_FORMAT,
    kdf: VAULT_KDF,
    iterations: session.iterations || VAULT_ITERATIONS,
    cipher: VAULT_CIPHER,
    salt: session.saltB64,
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(encryptedBuffer)),
    updatedAt,
  };
}

export async function unlockLocalVault(rawVault, passphrase) {
  if (typeof passphrase !== 'string' || !passphrase) {
    throw new Error('Passphrase is required to unlock local vault.');
  }
  let vault = rawVault;
  if (typeof rawVault === 'string') {
    try {
      vault = JSON.parse(rawVault);
    } catch {
      throw new Error('Corrupted encrypted localStorage vault.');
    }
  }
  if (!vault || typeof vault !== 'object' || vault.format !== LOCAL_VAULT_FORMAT) {
    throw new Error('Unsupported encrypted localStorage vault format.');
  }
  if (vault.kdf !== VAULT_KDF || vault.cipher !== VAULT_CIPHER) {
    throw new Error('Unsupported local vault encryption parameters.');
  }
  const iterations = Number(vault.iterations);
  if (!Number.isInteger(iterations) || iterations < 100000 || iterations > 5000000) {
    throw new Error('Invalid PBKDF2 iteration count in local vault.');
  }

  const salt = base64ToBytes(vault.salt);
  const iv = base64ToBytes(vault.iv);
  const ciphertext = base64ToBytes(vault.ciphertext);
  if (salt.length < 16 || iv.length !== 12 || ciphertext.length < 17) {
    throw new Error('Corrupted local vault cryptographic parameters.');
  }

  const subtle = getSubtle();
  const key = await deriveAesKey(passphrase, salt, iterations, ['encrypt', 'decrypt']);

  let decryptedBuffer;
  try {
    decryptedBuffer = await subtle.decrypt({ name: 'AES-GCM', iv }, key, ciphertext);
  } catch {
    throw new Error('Wrong passphrase.');
  }

  let payload;
  try {
    payload = JSON.parse(new TextDecoder().decode(decryptedBuffer));
  } catch {
    throw new Error('Decrypted local vault payload is invalid.');
  }

  return {
    session: { key, saltB64: vault.salt, iterations },
    data: {
      servers: Array.isArray(payload?.servers) ? payload.servers : [],
      aiConfig: payload?.aiConfig && typeof payload.aiConfig === 'object' ? payload.aiConfig : null,
    },
  };
}
