import { scryptAsync } from '@noble/hashes/scrypt.js';

export const MAGIC = 0x1c94d7de;
export const VERSION = 4;
export const HEADER_BYTES = 8;
export const SALT_BYTES = 16;
export const PREFIX_BYTES = HEADER_BYTES + SALT_BYTES;
export const MAC_BYTES = 64;
export const TAG_BYTES = 2 * MAC_BYTES;
export const BODY_OFFSET = PREFIX_BYTES + TAG_BYTES;
export const AES_IV_BYTES = 16;
export const SALSA_IV_BYTES = 24;
export const OVERHEAD = BODY_OFFSET + AES_IV_BYTES + SALSA_IV_BYTES;
export const SHA3_KEY_OFFSET = 48;
export const AES_KEY_OFFSET = 96;
export const SALSA_KEY_OFFSET = 128;
const KEY_BYTES = 160;

/** Derive the v4 key material in wire-format order for the two MACs, AES, and XSalsa20. */
export async function derive(
  passphrase: Uint8Array,
  salt: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  const password = new Uint8Array(passphrase);
  try {
    return await scryptAsync(password, salt, { N: 32768, r: 8, p: 1, dkLen: KEY_BYTES });
  } finally {
    password.fill(0);
  }
}
