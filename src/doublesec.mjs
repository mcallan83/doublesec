#!/usr/bin/env node
import { link, lstat, mkdtemp, open, rm } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { Writable } from 'node:stream';
import { parseArgs } from 'node:util';
import { checkFileSize, decryptFile, encryptFile } from './file.ts';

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

async function checkOutputPath(path) {
  try {
    // A dangling symlink also occupies the destination path.
    await lstat(path);
  } catch (error) {
    if (error.code === 'ENOENT') return;
    throw error;
  }
  throw new Error(`Output already exists: ${path}`);
}

async function writeOutput(path, processFile) {
  const controller = new AbortController();
  const interrupt = (signal, code) => {
    if (!controller.signal.aborted) {
      controller.abort(new Error(`Interrupted by ${signal}`));
      process.exitCode = code;
    }
  };
  const onSigint = () => interrupt('SIGINT', 130);
  const onSigterm = () => interrupt('SIGTERM', 143);
  process.on('SIGINT', onSigint);
  process.on('SIGTERM', onSigterm);
  let directory;
  try {
    directory = await mkdtemp(join(dirname(path), '.doublesec-'));
    controller.signal.throwIfAborted();
    const temporaryPath = join(directory, 'output');
    const output = await open(temporaryPath, 'wx+', 0o600);
    try {
      await processFile(output, controller.signal);
    } finally {
      await output.close();
    }
    controller.signal.throwIfAborted();
    // Publish only the complete file, without replacing any existing entry.
    await link(temporaryPath, path);
  } catch (error) {
    if (error.code === 'EEXIST') throw new Error(`Output already exists: ${path}`);
    throw error;
  } finally {
    try {
      if (directory) await rm(directory, { recursive: true, force: true });
    } finally {
      process.off('SIGINT', onSigint);
      process.off('SIGTERM', onSigterm);
    }
  }
  controller.signal.throwIfAborted();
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

  await checkOutputPath(values.output);
  const source = await open(input, 'r');
  try {
    const encrypting = command === 'encrypt';
    await checkFileSize(source, encrypting);
    const passphrase = await readPassphrase(encrypting);
    try {
      if (!passphrase.length) throw new Error('Passphrase must not be empty');
      const operation = encrypting ? encryptFile : decryptFile;
      await writeOutput(values.output, (output, signal) =>
        operation(source, output, passphrase, signal),
      );
    } finally {
      passphrase.fill(0);
    }
  } finally {
    await source.close();
  }
}

main().catch((error) => {
  process.stderr.write(`doublesec: ${error.message}\n`);
  if (!process.exitCode) process.exitCode = 1;
});
