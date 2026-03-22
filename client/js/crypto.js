'use strict';

// ── E2E Encryption Module ────────────────────────────────────────────
// AES-256-GCM + PBKDF2-SHA256
// All crypto operations happen exclusively in the browser.
// The server never sees plaintext, keys, or passwords.

const PBKDF2_ITERATIONS = 600_000;
const IV_LENGTH = 12;

/**
 * Derive an AES-256-GCM key from a password + salt via PBKDF2.
 * @param {string} password
 * @param {string} salt
 * @returns {Promise<CryptoKey>}
 */
export async function deriveKey(password, salt) {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    enc.encode(password),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: enc.encode(salt),
      iterations: PBKDF2_ITERATIONS,
      hash: 'SHA-256',
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Build a deterministic salt from the pair ID (sorted usernames).
 * @param {string} pairId
 * @returns {string}
 */
export function makeSalt(pairId) {
  return `encrypted-chat:${pairId}`;
}

/**
 * Encrypt a message (text or binary).
 *
 * Plaintext structure (encrypted as a whole):
 *   { contentType: "text"|"image"|"video", data: <base64>, fileName?: string }
 *
 * @param {object} plainObj  — { contentType, data, fileName? }
 * @param {CryptoKey} key
 * @returns {Promise<{ iv: string, ciphertext: string }>}
 */
export async function encrypt(plainObj, key) {
  const enc = new TextEncoder();
  const plaintext = enc.encode(JSON.stringify(plainObj));
  const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));

  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    plaintext
  );

  return {
    iv: arrayBufferToBase64(iv),
    ciphertext: arrayBufferToBase64(ciphertext),
  };
}

/**
 * Decrypt a message back to the plaintext object.
 * @param {{ iv: string, ciphertext: string }} encrypted
 * @param {CryptoKey} key
 * @returns {Promise<{ contentType: string, data: string, fileName?: string }>}
 */
export async function decrypt(encrypted, key) {
  const iv = base64ToArrayBuffer(encrypted.iv);
  const ciphertext = base64ToArrayBuffer(encrypted.ciphertext);

  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv },
    key,
    ciphertext
  );

  return JSON.parse(new TextDecoder().decode(decrypted));
}

// ── Helpers for file → base64 ────────────────────────────────────────

/**
 * Read a File/Blob as a base64 data-URL string.
 * @param {File} file
 * @returns {Promise<string>}
 */
export function fileToBase64(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = () => reject(reader.error);
    reader.onabort = () => reject(new Error('File read aborted'));
    reader.readAsDataURL(file);
  });
}

// ── Base64 ↔ ArrayBuffer ────────────────────────────────────────────

function arrayBufferToBase64(buffer) {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

function base64ToArrayBuffer(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
}
