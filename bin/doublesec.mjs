#!/usr/bin/env node
import { link, mkdtemp, open, rm } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { Writable } from 'node:stream';
import { parseArgs } from 'node:util';
import { decryptFile, encryptFile } from '../dist/file.js';

const usage = `Usage: doublesec <encrypt|decrypt> <input> -o <output>

  -o, --output <path>  Write to a new file
  -h, --help           Show this help

Enter a passphrase at the terminal or supply it through stdin.`;

async function readPassphrase(confirm) {
  if (!process.stdin.isTTY) {
    const chunks = [];
    for await (const chunk of process.stdin) chunks.push(chunk);
    const bytes = Buffer.concat(chunks);
    // Strip one LF or CRLF while preserving all other bytes.
    let end = bytes.length;
    if (bytes[end - 1] === 10) {
      end--;
      if (bytes[end - 1] === 13) end--;
    }
    return bytes.subarray(0, end);
  }

  // Readline handles terminal editing and raw mode. Discard its echo.
  const output = new Writable({
    write(_chunk, _encoding, done) {
      done();
    },
  });
  const terminal = createInterface({
    input: process.stdin,
    output,
    terminal: true,
    historySize: 0,
  });
  const controller = new AbortController();
  terminal.once('close', () => controller.abort());
  terminal.once('SIGINT', () => terminal.close());

  async function prompt(label) {
    process.stderr.write(label);
    try {
      return await terminal.question('', { signal: controller.signal });
    } finally {
      process.stderr.write('\n');
    }
  }

  try {
    const passphrase = await prompt('Passphrase: ');
    if (confirm && passphrase && passphrase !== (await prompt('Confirm passphrase: '))) {
      throw new Error('Passphrases do not match');
    }
    return Buffer.from(passphrase, 'utf8');
  } catch (error) {
    if (controller.signal.aborted) throw new Error('Passphrase entry cancelled');
    throw error;
  } finally {
    terminal.close();
  }
}

async function writeOutput(path, processFile) {
  // Publish only the complete file, without replacing any existing entry.
  const directory = await mkdtemp(join(dirname(path), '.doublesec-'));
  const temporaryPath = join(directory, 'output');
  try {
    const output = await open(temporaryPath, 'wx+', 0o600);
    try {
      await processFile(output);
    } finally {
      await output.close();
    }
    await link(temporaryPath, path);
  } catch (error) {
    if (error.code === 'EEXIST') throw new Error(`Output already exists: ${path}`);
    throw error;
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

async function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      output: { type: 'string', short: 'o' },
      help: { type: 'boolean', short: 'h' },
    },
  });

  if (values.help) {
    process.stdout.write(`${usage}\n`);
    return;
  }

  const [command, input] = positionals;
  if (
    positionals.length !== 2 ||
    !input ||
    !values.output ||
    !['encrypt', 'decrypt'].includes(command)
  ) {
    throw new Error(usage);
  }

  const source = await open(input, 'r');
  try {
    const encrypting = command === 'encrypt';
    const passphrase = await readPassphrase(encrypting);
    try {
      if (!passphrase.length) throw new Error('Passphrase must not be empty');
      const operation = encrypting ? encryptFile : decryptFile;
      await writeOutput(values.output, (output) => operation(source, output, passphrase));
    } finally {
      passphrase.fill(0);
    }
  } finally {
    await source.close();
  }
}

main().catch((error) => {
  process.stderr.write(`doublesec: ${error.message}\n`);
  process.exitCode = 1;
});
