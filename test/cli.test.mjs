import assert from 'node:assert/strict';
import { execFileSync, execSync, spawn, spawnSync } from 'node:child_process';
import {
  closeSync,
  copyFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readSync,
  readdirSync,
  rmSync,
  symlinkSync,
  truncateSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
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
  symlinkSync(
    fileURLToPath(new URL('node_modules', root)),
    join(directory, 'node_modules'),
    'junction',
  );
  writeFileSync(join(directory, 'package.json'), JSON.stringify(manifest));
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
  execFileSync(
    process.execPath,
    [
      fileURLToPath(new URL('node_modules/vite-plus/bin/vp', root)),
      'pack',
      'src/doublesec.mjs',
      '--platform',
      'node',
      '--no-dts',
      '--no-clean',
      '--out-dir',
      bin,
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

test('packs the library entry and supporting files with working JavaScript and TypeScript exports', () => {
  assert.deepEqual(readdirSync(join(directory, 'dist')).sort(), ['index.d.ts', 'index.js']);
  for (const file of [cli, join(directory, 'dist', 'index.js')]) {
    assert.doesNotMatch(readFileSync(file, 'utf8'), /from\s+["']\.\//);
  }
  const entry = execFileSync(
    process.execPath,
    [
      '--input-type=module',
      '-e',
      "import { encrypt } from 'doublesec'; console.log(typeof encrypt)",
    ],
    { cwd: directory, encoding: 'utf8' },
  );
  assert.equal(entry.trim(), 'function');

  writeFileSync(
    join(directory, 'consumer.ts'),
    "import { encrypt } from 'doublesec';\nvoid encrypt({ data: new Uint8Array(), passphrase: new Uint8Array([1]) });\n",
  );
  execFileSync(
    process.execPath,
    [
      fileURLToPath(new URL('node_modules/typescript/bin/tsc', root)),
      '--noEmit',
      '--strict',
      '--skipLibCheck',
      '--module',
      'NodeNext',
      '--target',
      'ES2022',
      'consumer.ts',
    ],
    { cwd: directory, stdio: 'pipe' },
  );
});

test('npm pack builds and includes the CLI from a clean source tree', () => {
  const packageDir = join(directory, 'package-source');
  mkdirSync(packageDir);
  for (const file of ['package.json', 'tsconfig.json', 'vite.config.ts', 'README.md', 'LICENSE']) {
    copyFileSync(new URL(file, root), join(packageDir, file));
  }
  for (const source of ['src', 'demo']) {
    cpSync(new URL(source, root), join(packageDir, source), { recursive: true });
  }
  symlinkSync(
    fileURLToPath(new URL('node_modules', root)),
    join(packageDir, 'node_modules'),
    'junction',
  );

  const output = execSync('npm pack --dry-run --json', {
    cwd: packageDir,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: 60_000,
  });
  const jsonStart = output.search(/(?:^|\n)[[{]\s*\n/);
  assert.notEqual(jsonStart, -1, 'Expected JSON output from npm pack');
  const result = JSON.parse(output.slice(jsonStart));
  const packed = Array.isArray(result) ? result[0] : result[manifest.name];
  const files = packed.files.map((file) => file.path);
  for (const file of ['bin/doublesec.js', 'dist/index.js', 'dist/index.d.ts']) {
    assert.ok(files.includes(file), `Expected ${file} in the npm package`);
  }
  assert.match(
    readFileSync(join(packageDir, manifest.bin.doublesec), 'utf8'),
    /^#!\/usr\/bin\/env node/,
  );
}, 60_000);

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

test.skipIf(process.platform === 'win32').each([
  ['SIGINT', 130],
  ['SIGTERM', 143],
])(
  'cleans up partially decrypted output on %s',
  async (signal, expectedCode) => {
    const work = join(directory, `interrupted-${signal}`);
    mkdirSync(work);
    const plaintext = join(work, 'plaintext');
    const ciphertext = join(work, 'ciphertext');
    const output = join(work, 'output');
    writeFileSync(plaintext, '');
    truncateSync(plaintext, 64 * 1024 * 1024);
    const encrypted = run(['encrypt', plaintext, '-o', ciphertext], 'test passphrase');
    assert.equal(encrypted.status, 0, encrypted.stderr);

    const child = spawn(process.execPath, [cli, 'decrypt', ciphertext, '-o', output], {
      cwd: work,
      stdio: ['pipe', 'ignore', 'pipe'],
    });
    let stderr = '';
    child.stderr.setEncoding('utf8');
    child.stderr.on('data', (data) => {
      stderr += data;
    });
    const completed = new Promise((resolve, reject) => {
      child.once('error', reject);
      child.once('close', (code, terminatingSignal) => resolve({ code, terminatingSignal }));
    });
    child.stdin.end('test passphrase');

    try {
      const deadline = Date.now() + 15_000;
      let interrupted = false;
      while (Date.now() < deadline && child.exitCode === null && child.signalCode === null) {
        const staging = readdirSync(work).find((name) => name.startsWith('.doublesec-'));
        const stagedFile = staging && join(work, staging, 'output');
        if (stagedFile && existsSync(stagedFile)) {
          let fd;
          try {
            fd = openSync(stagedFile, 'r');
            const sample = Buffer.alloc(32);
            if (
              readSync(fd, sample, 0, sample.length, 0) === sample.length &&
              sample.every((b) => b === 0)
            ) {
              assert.ok(child.kill(signal));
              interrupted = true;
              break;
            }
          } catch (error) {
            if (error.code !== 'ENOENT') throw error;
          } finally {
            if (fd !== undefined) closeSync(fd);
          }
        }
        await delay(1);
      }

      assert.ok(interrupted, 'Expected to interrupt after plaintext was staged');
      const result = await completed;
      assert.equal(result.code, expectedCode, stderr);
      assert.equal(result.terminatingSignal, null);
      assert.match(stderr, new RegExp(`Interrupted by ${signal}`));
      assert.equal(existsSync(output), false);
      assert.deepEqual(
        readdirSync(work).filter((name) => name.startsWith('.doublesec-')),
        [],
      );
    } finally {
      if (child.exitCode === null && child.signalCode === null) {
        child.kill('SIGKILL');
        await completed;
      }
    }
  },
  30_000,
);

test('refuses to replace an existing output or overwrite the input', () => {
  writeFileSync(join(directory, 'source'), 'plaintext');
  writeFileSync(join(directory, 'destination'), 'existing file');

  for (const [path, contents] of [
    ['destination', 'existing file'],
    ['source', 'plaintext'],
  ]) {
    const result = run(['encrypt', 'source', '-o', path]);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /Output already exists/);
    assert.equal(readFileSync(join(directory, path), 'utf8'), contents);
  }
});

test.skipIf(process.platform === 'win32')(
  'rejects a dangling output symlink before opening input',
  () => {
    const destination = join(directory, 'dangling-output');
    symlinkSync('missing-target', destination);

    const result = run(['decrypt', 'missing-input', '-o', destination]);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /Output already exists/);
  },
);

test('checks the file size limit before reading the passphrase', () => {
  const input = join(directory, 'size-limit-input');
  const output = join(directory, 'size-limit-output');
  const maxPlaintext = 256 * 1024 ** 3 - 64;
  writeFileSync(input, '');

  for (const [command, limit] of [
    ['encrypt', maxPlaintext],
    ['decrypt', maxPlaintext + 192],
  ]) {
    truncateSync(input, limit);
    const atLimit = run([command, input, '-o', output]);
    assert.equal(atLimit.status, 1);
    assert.match(atLimit.stderr, /Passphrase must not be empty/);

    truncateSync(input, limit + 1);
    const aboveLimit = run([command, input, '-o', output]);
    assert.equal(aboveLimit.status, 1);
    assert.match(aboveLimit.stderr, /maximum supported size/);
    assert.equal(existsSync(output), false);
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
