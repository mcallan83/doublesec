import assert from 'node:assert/strict';
import { test, vi } from 'vite-plus/test';
import { encrypt, stringToBytes } from '../src/index.ts';

async function setup(onTestFinished) {
  const elements = {
    '#password': { value: '' },
    '#input': { value: '' },
    '#output': { value: '' },
    '#status': { textContent: '' },
    fieldset: { disabled: false },
  };
  let submit;
  const form = {
    addEventListener(type, handler) {
      assert.equal(type, 'submit');
      submit = handler;
    },
  };
  vi.stubGlobal('document', {
    querySelector(selector) {
      if (selector === 'form') return form;
      assert.ok(Object.hasOwn(elements, selector), `Unexpected selector: ${selector}`);
      return elements[selector];
    },
  });
  onTestFinished(() => {
    vi.unstubAllGlobals();
    vi.resetModules();
  });
  await import('../demo/main.ts');

  return {
    elements,
    submit: (value) => {
      let prevented = false;
      const result = submit({
        preventDefault() {
          prevented = true;
        },
        submitter: { getAttribute: () => value },
      });
      assert.equal(prevented, true);
      return result;
    },
  };
}

test('demo encrypts and decrypts text while disabling controls', async ({ onTestFinished }) => {
  const { elements, submit } = await setup(onTestFinished);
  elements['#password'].value = 'demo passphrase';
  elements['#input'].value = 'Hello, 世界';

  const encryption = submit('encrypt');
  assert.equal(elements.fieldset.disabled, true);
  assert.equal(elements['#status'].textContent, 'Encrypting…');
  await submit('decrypt');
  assert.equal(elements['#status'].textContent, 'Encrypting…');
  await encryption;
  assert.equal(elements.fieldset.disabled, false);
  assert.equal(elements['#status'].textContent, 'Encrypted to hexadecimal.');
  const ciphertext = elements['#output'].value;
  assert.match(ciphertext, /^(?:[0-9a-f]{2})+$/);

  elements['#input'].value = `${ciphertext.slice(0, 40)} \n${ciphertext.slice(40)}`;
  const decryption = submit('decrypt');
  assert.equal(elements.fieldset.disabled, true);
  assert.equal(elements['#status'].textContent, 'Decrypting…');
  await decryption;
  assert.equal(elements.fieldset.disabled, false);
  assert.equal(elements['#output'].value, 'Hello, 世界');
  assert.equal(elements['#status'].textContent, 'Decrypted to text.');

  elements['#password'].value = 'wrong passphrase';
  await submit('decrypt');
  assert.equal(elements['#output'].value, '');
  assert.match(elements['#status'].textContent, /authentication failed/);
  assert.equal(elements.fieldset.disabled, false);
});

test('demo reports invalid hex and non-UTF-8 plaintext without leaving stale output', async ({
  onTestFinished,
}) => {
  const { elements, submit } = await setup(onTestFinished);
  elements['#password'].value = 'demo passphrase';
  elements['#output'].value = 'stale result';
  for (const invalid of ['', 'a', 'zz']) {
    elements['#input'].value = invalid;
    await submit('decrypt');
    assert.equal(elements['#output'].value, '');
    assert.equal(elements['#status'].textContent, 'Enter a ciphertext in hexadecimal.');
    assert.equal(elements.fieldset.disabled, false);
  }

  const ciphertext = await encrypt({
    passphrase: stringToBytes('demo passphrase'),
    data: Uint8Array.of(0xff),
  });
  elements['#input'].value = Buffer.from(ciphertext).toString('hex');
  await submit('decrypt');
  assert.equal(elements['#output'].value, '');
  assert.notEqual(elements['#status'].textContent, 'Decrypted to text.');
  assert.equal(elements.fieldset.disabled, false);
});
