import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import {
  copyFileSync,
  closeSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, test } from 'vite-plus/test';
import { decrypt, encrypt } from '../src/index.ts';

const root = new URL('../', import.meta.url);
const manifest = JSON.parse(readFileSync(new URL('package.json', root), 'utf8'));
let directory;
let cli;

beforeAll(() => {
  directory = mkdtempSync(join(tmpdir(), 'doublesec-cli-'));
  const bin = join(directory, 'bin');
  mkdirSync(bin);
  cli = join(bin, basename(manifest.bin.doublesec));
  copyFileSync(new URL(manifest.bin.doublesec, root), cli);
  symlinkSync(
    fileURLToPath(new URL('node_modules', root)),
    join(directory, 'node_modules'),
    'junction',
  );
  writeFileSync(join(directory, 'package.json'), '{"type":"module"}');
  execFileSync(
    process.execPath,
    [
      fileURLToPath(new URL('node_modules/vite-plus/bin/vp', root)),
      'pack',
      '--out-dir',
      join(directory, 'dist'),
    ],
    { cwd: root },
  );
}, 30_000);

afterAll(() => {
  if (directory) rmSync(directory, { recursive: true, force: true });
});

function run(args, input = '', stdin = 'pipe') {
  const result = spawnSync(process.execPath, [cli, ...args], {
    cwd: directory,
    input,
    stdio: [stdin, 'pipe', 'pipe'],
    encoding: 'utf8',
    timeout: 10_000,
  });
  assert.ifError(result.error);
  return result;
}

test('round-trips a binary file with redirected and piped passphrases', () => {
  const original = Buffer.from([0, 128, 255, 10, 13]);
  writeFileSync(join(directory, 'original'), original);
  const secret = ' clé 🔑 ';
  writeFileSync(join(directory, 'passphrase'), `${secret}\r\n`);
  const passphrase = openSync(join(directory, 'passphrase'), 'r');
  try {
    const encryption = run(['encrypt', 'original', '-o', 'encrypted'], '', passphrase);
    assert.equal(encryption.status, 0, encryption.stderr);
    assert.equal(encryption.stderr, '');
  } finally {
    closeSync(passphrase);
  }
  assert.equal(readFileSync(join(directory, 'encrypted')).length, original.length + 192);

  const decryption = run(['decrypt', 'encrypted', '--output', 'restored'], `${secret}\n`);
  assert.equal(decryption.status, 0, decryption.stderr);
  assert.equal(decryption.stderr, '');
  assert.deepEqual(readFileSync(join(directory, 'restored')), original);
  assert.deepEqual(readFileSync(join(directory, 'original')), original);
});

test('rejects empty stdin and a wrong passphrase without creating output', () => {
  writeFileSync(join(directory, 'empty-input'), '');
  for (const input of ['', '\n', '\r\n']) {
    const result = run(['encrypt', 'empty-input', '-o', 'missing-output'], input);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /Passphrase must not be empty/);
    assert.equal(existsSync(join(directory, 'missing-output')), false);
  }

  const encryption = run(['encrypt', 'empty-input', '-o', 'empty-encrypted'], 'correct');
  assert.equal(encryption.status, 0, encryption.stderr);
  const decryption = run(['decrypt', 'empty-encrypted', '-o', 'missing-output'], 'incorrect');
  assert.equal(decryption.status, 1);
  assert.match(decryption.stderr, /authentication failed/);
  assert.equal(existsSync(join(directory, 'missing-output')), false);
});

test('interoperates with the library across chunk boundaries and rejects late tampering', async () => {
  const plaintext = Buffer.alloc(2 * 1024 * 1024 + 65);
  for (let offset = 0; offset < plaintext.length; offset++) plaintext[offset] = offset % 251;
  const passphrase = Buffer.from('chunk test');
  writeFileSync(join(directory, 'chunk-plain'), plaintext);

  const encrypted = run(['encrypt', 'chunk-plain', '-o', 'chunk-cli'], passphrase);
  assert.equal(encrypted.status, 0, encrypted.stderr);
  const data = readFileSync(join(directory, 'chunk-cli'));
  assert.deepEqual(Buffer.from(await decrypt({ data, passphrase })), plaintext);

  const libraryCiphertext = await encrypt({ data: plaintext, passphrase });
  writeFileSync(join(directory, 'chunk-library'), libraryCiphertext);
  const decrypted = run(['decrypt', 'chunk-library', '-o', 'chunk-restored'], passphrase);
  assert.equal(decrypted.status, 0, decrypted.stderr);
  assert.deepEqual(readFileSync(join(directory, 'chunk-restored')), plaintext);

  libraryCiphertext[libraryCiphertext.length - 1] ^= 1;
  writeFileSync(join(directory, 'chunk-tampered'), libraryCiphertext);
  const tampered = run(['decrypt', 'chunk-tampered', '-o', 'chunk-rejected'], passphrase);
  assert.equal(tampered.status, 1);
  assert.match(tampered.stderr, /authentication failed/);
  assert.equal(existsSync(join(directory, 'chunk-rejected')), false);
});

test('refuses to replace an existing output or overwrite the input', () => {
  writeFileSync(join(directory, 'source'), 'plaintext');
  writeFileSync(join(directory, 'destination'), 'existing file');

  for (const [path, contents] of [
    ['destination', 'existing file'],
    ['source', 'plaintext'],
  ]) {
    const result = run(['encrypt', 'source', '-o', path], 'passphrase');
    assert.equal(result.status, 1);
    assert.match(result.stderr, /Output already exists/);
    assert.equal(readFileSync(join(directory, path), 'utf8'), contents);
  }
});

test('prints help and rejects invalid arguments', () => {
  const help = run(['--help']);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /Usage: doublesec/);

  for (const args of [[], ['encrypt', 'original'], ['unknown', 'original', '-o', 'output']]) {
    const result = run(args);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /Usage: doublesec/);
  }
});
