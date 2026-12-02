import assert from 'node:assert/strict';
import { mkdtemp, open, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'vite-plus/test';
import { checkFileSize, decryptFile, encryptFile } from '../src/file.ts';
import { OVERHEAD } from '../src/format.ts';
import { decrypt, encrypt } from '../src/index.ts';

const passphrase = Buffer.from('file coverage');

async function withFiles(onTestFinished, data, run) {
  const directory = await mkdtemp(join(tmpdir(), 'doublesec-files-'));
  onTestFinished(() => rm(directory, { recursive: true, force: true }));
  const source = join(directory, 'input');
  const destination = join(directory, 'output');
  await writeFile(source, data);
  const input = await open(source, 'r');
  try {
    const output = await open(destination, 'wx+');
    try {
      await run(input, output);
    } finally {
      await output.close();
    }
  } finally {
    await input.close();
  }
  return readFile(destination);
}

test('streaming encryption produces library-compatible ciphertext across a chunk boundary', async ({
  onTestFinished,
}) => {
  const plaintext = Buffer.alloc(1024 * 1024 + 65, 0xa5);
  const data = await withFiles(onTestFinished, plaintext, async (input, output) => {
    await checkFileSize(input, true);
    await encryptFile(input, output, passphrase);
  });
  assert.deepEqual(Buffer.from(await decrypt({ data, passphrase })), plaintext);
});

test('streaming decryption accepts library ciphertext and rejects tampered payloads', async ({
  onTestFinished,
}) => {
  const plaintext = Buffer.alloc(1024 * 1024 + 65, 0x5a);
  const ciphertext = await encrypt({ data: plaintext, passphrase });
  const restored = await withFiles(onTestFinished, ciphertext, async (input, output) => {
    await checkFileSize(input, false);
    await decryptFile(input, output, passphrase);
  });
  assert.deepEqual(restored, plaintext);

  ciphertext[ciphertext.length - 1] ^= 1;
  const staged = await withFiles(onTestFinished, ciphertext, async (input, output) => {
    await assert.rejects(decryptFile(input, output, passphrase), /authentication failed/);
  });
  assert.deepEqual(staged, Buffer.from(ciphertext.subarray(OVERHEAD)));
});

test('streaming operations reject an already aborted signal without writing', async ({
  onTestFinished,
}) => {
  const reason = new Error('cancelled');
  const signal = AbortSignal.abort(reason);
  const plaintext = Buffer.from('cancelled file');
  const ciphertext = await encrypt({ data: plaintext, passphrase });
  for (const [operation, data] of [
    [encryptFile, plaintext],
    [decryptFile, ciphertext],
  ]) {
    const staged = await withFiles(onTestFinished, data, async (input, output) => {
      await assert.rejects(
        operation(input, output, passphrase, signal),
        (error) => error === reason,
      );
    });
    assert.equal(staged.length, 0);
  }
});

test('streaming decryption rejects invalid, unsupported, and truncated headers before staging', async ({
  onTestFinished,
}) => {
  for (const [hex, error] of [
    ['1c94d7de', /Invalid TripleSec header/],
    ['0000000000000004', /Invalid TripleSec header/],
    ['1c94d7de00000003', /Unsupported TripleSec version 3/],
    ['1c94d7de00000004', /Truncated TripleSec ciphertext/],
  ]) {
    const staged = await withFiles(
      onTestFinished,
      Buffer.from(hex, 'hex'),
      async (input, output) => {
        await assert.rejects(decryptFile(input, output, passphrase), error);
      },
    );
    assert.equal(staged.length, 0);
  }
});
