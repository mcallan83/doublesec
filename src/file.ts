import {
  createCipheriv,
  createDecipheriv,
  createHmac,
  randomBytes,
  timingSafeEqual,
} from 'node:crypto';
import type { FileHandle } from 'node:fs/promises';
import { xsalsa20 } from '@noble/ciphers/salsa.js';
import {
  AES_IV_BYTES,
  AES_KEY_OFFSET,
  BODY_OFFSET,
  derive,
  HEADER_BYTES,
  MAGIC,
  OVERHEAD,
  PREFIX_BYTES,
  SALSA_IV_BYTES,
  SALSA_KEY_OFFSET,
  SHA3_KEY_OFFSET,
  VERSION,
} from './format.js';

const SALSA_BLOCK_BYTES = 64;
const CHUNK_BYTES = 1024 * 1024;
// Noble reserves the last 32-bit XSalsa20 counter value.
const MAX_PAYLOAD_BYTES = (2 ** 32 - 1) * SALSA_BLOCK_BYTES;

function checkPayloadSize(bytes: number) {
  if (bytes > MAX_PAYLOAD_BYTES) {
    throw new Error('File payload exceeds the maximum supported size of 256 GiB minus 64 bytes');
  }
}

export async function checkFileSize(input: FileHandle, encrypting: boolean) {
  const stat = await input.stat();
  if (stat.isFile()) checkPayloadSize(stat.size - (encrypting ? 0 : OVERHEAD));
}

async function readAt(file: FileHandle, buffer: Buffer, position: number) {
  let length = 0;
  while (length < buffer.length) {
    const { bytesRead } = await file.read(
      buffer,
      length,
      buffer.length - length,
      position + length,
    );
    if (!bytesRead) break;
    length += bytesRead;
  }
  return buffer.subarray(0, length);
}

async function writeAt(file: FileHandle, buffer: Uint8Array, position: number) {
  let length = 0;
  while (length < buffer.length) {
    const { bytesWritten } = await file.write(
      buffer,
      length,
      buffer.length - length,
      position + length,
    );
    if (!bytesWritten) throw new Error('Could not write output');
    length += bytesWritten;
  }
}

async function* chunks(file: FileHandle, start: number, signal?: AbortSignal) {
  // Every chunk except the last ends on an XSalsa20 block boundary.
  const buffer = Buffer.alloc(CHUNK_BYTES);
  try {
    for (let position = start; ; position += CHUNK_BYTES) {
      signal?.throwIfAborted();
      const chunk = await readAt(file, buffer, position);
      signal?.throwIfAborted();
      checkPayloadSize(position - start + chunk.length);
      if (chunk.length) yield chunk;
      if (chunk.length < CHUNK_BYTES) break;
    }
  } finally {
    buffer.fill(0);
  }
}

function authenticate(keys: Uint8Array, prefix: Uint8Array) {
  const sha512 = createHmac('sha512', keys.subarray(0, SHA3_KEY_OFFSET));
  const sha3 = createHmac('sha3-512', keys.subarray(SHA3_KEY_OFFSET, AES_KEY_OFFSET));
  function update(bytes: Uint8Array) {
    sha512.update(bytes);
    sha3.update(bytes);
  }
  update(prefix);
  return {
    update,
    digest: () => Buffer.concat([sha512.digest(), sha3.digest()]),
  };
}

export async function encryptFile(
  input: FileHandle,
  output: FileHandle,
  passphrase: Uint8Array,
  signal?: AbortSignal,
) {
  signal?.throwIfAborted();
  const header = Buffer.alloc(OVERHEAD);
  header.writeUInt32BE(MAGIC, 0);
  header.writeUInt32BE(VERSION, 4);
  randomBytes(PREFIX_BYTES - HEADER_BYTES).copy(header, HEADER_BYTES);
  const aesIV = randomBytes(AES_IV_BYTES);
  aesIV.copy(header, BODY_OFFSET);
  const salsaIV = randomBytes(SALSA_IV_BYTES);

  const prefix = header.subarray(0, PREFIX_BYTES);
  const keys = await derive(passphrase, prefix.subarray(HEADER_BYTES));
  try {
    signal?.throwIfAborted();
    const aes = createCipheriv(
      'aes-256-ctr',
      keys.subarray(AES_KEY_OFFSET, SALSA_KEY_OFFSET),
      aesIV,
    );
    const salsaKey = keys.subarray(SALSA_KEY_OFFSET);
    aes.update(salsaIV).copy(header, BODY_OFFSET + AES_IV_BYTES);
    const mac = authenticate(keys, prefix);
    mac.update(header.subarray(BODY_OFFSET));
    await writeAt(output, header, 0);

    let offset = 0;
    for await (const chunk of chunks(input, 0, signal)) {
      xsalsa20(salsaKey, salsaIV, chunk, chunk, offset / SALSA_BLOCK_BYTES);
      const ciphertext = aes.update(chunk);
      mac.update(ciphertext);
      await writeAt(output, ciphertext, OVERHEAD + offset);
      offset += chunk.length;
    }
    aes.final();
    await writeAt(output, mac.digest(), PREFIX_BYTES);
  } finally {
    keys.fill(0);
  }
}

export async function decryptFile(
  input: FileHandle,
  output: FileHandle,
  passphrase: Uint8Array,
  signal?: AbortSignal,
) {
  signal?.throwIfAborted();
  const header = await readAt(input, Buffer.alloc(OVERHEAD), 0);
  signal?.throwIfAborted();
  if (header.length < HEADER_BYTES || header.readUInt32BE(0) !== MAGIC) {
    throw new Error('Invalid TripleSec header');
  }
  const version = header.readUInt32BE(4);
  if (version !== VERSION) throw new Error(`Unsupported TripleSec version ${version}`);
  if (header.length < OVERHEAD) throw new Error('Truncated TripleSec ciphertext');

  const prefix = header.subarray(0, PREFIX_BYTES);
  const keys = await derive(passphrase, prefix.subarray(HEADER_BYTES));
  try {
    signal?.throwIfAborted();
    const mac = authenticate(keys, prefix);
    mac.update(header.subarray(BODY_OFFSET));

    // Stage the exact bytes being authenticated in the private output file. This
    // also prevents changes to the source file between authentication and decryption.
    let offset = 0;
    for await (const chunk of chunks(input, OVERHEAD, signal)) {
      mac.update(chunk);
      await writeAt(output, chunk, offset);
      offset += chunk.length;
    }
    if (!timingSafeEqual(mac.digest(), header.subarray(PREFIX_BYTES, BODY_OFFSET))) {
      throw new Error('DoubleSec authentication failed');
    }

    const ivEnd = BODY_OFFSET + AES_IV_BYTES;
    const aes = createDecipheriv(
      'aes-256-ctr',
      keys.subarray(AES_KEY_OFFSET, SALSA_KEY_OFFSET),
      header.subarray(BODY_OFFSET, ivEnd),
    );
    const salsaIV = aes.update(header.subarray(ivEnd));
    const salsaKey = keys.subarray(SALSA_KEY_OFFSET);
    offset = 0;
    for await (const chunk of chunks(output, 0, signal)) {
      const plaintext = aes.update(chunk);
      try {
        xsalsa20(salsaKey, salsaIV, plaintext, plaintext, offset / SALSA_BLOCK_BYTES);
        await writeAt(output, plaintext, offset);
      } finally {
        plaintext.fill(0);
      }
      offset += chunk.length;
    }
    aes.final();
  } finally {
    keys.fill(0);
  }
}
