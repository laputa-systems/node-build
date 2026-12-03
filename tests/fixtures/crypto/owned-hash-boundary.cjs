'use strict';
const crypto = require('node:crypto');
const names = ['SHA-1', 'SHA-256', 'SHA-384', 'SHA-512', 'SHA3-256', 'SHA3-384', 'SHA3-512'];
const reference = process.argv.includes('--reference');

function capture(fn) {
  try { return { value: fn() }; } catch (e) {
    return { name: e.name, code: e.code, message: e.message, library: e.library, reason: e.reason };
  }
}

async function main() {
  const compatible = [];
  for (const name of names) {
    for (const bytes of [Buffer.alloc(0), Buffer.from('abc')]) {
      const digest = await crypto.subtle.digest(name, bytes);
      compatible.push([name, bytes.toString('hex'), Buffer.from(digest).toString('hex')]);
    }
  }
  crypto.createSign('sha256');
  crypto.getHashes();
  compatible.push(['cached-hash', crypto.createHash('sha256').update('abc').digest('hex')]);
  compatible.push(['cached-one-shot', crypto.hash('sha256', 'abc')]);
  for (const run of [
    () => crypto.createHash('sha256', { outputLength: 1 }),
    () => crypto.hash('sha256', 'x', { outputLength: 1 }),
    () => crypto.createHash('sha256', { functionName: Buffer.from('x') }),
    () => crypto.hash('sha256', 'x', { functionName: Buffer.from('x') }),
    () => crypto.createHash('sha256', { functionName: Buffer.from([0]) }),
    () => crypto.hash('sha256', 'x', { functionName: Buffer.from([0]) }),
    () => crypto.createHash('sha256', { customization: Buffer.from('x') }),
    () => crypto.hash('sha256', 'x', { customization: Buffer.from('x') }),
    () => crypto.createHash('not-a-digest', { customization: Buffer.from([0]) }),
    () => crypto.hash('not-a-digest', 'x', { customization: Buffer.from([0]) }),
    () => crypto.createHash('not-a-digest'),
    () => crypto.hash('not-a-digest', 'x'),
  ]) compatible.push(capture(run));
  const result = { compatible };
  if (!reference) {
    const retired = [];
    for (const digest of ['sha224', 'sha3-224', 'sha512-256', 'blake2b512', 'shake128',
                          '2.16.840.1.101.3.4.2.5', '2.16.840.1.101.3.4.2.11', '1.2.156.10197.1.401']) {
      for (const options of [undefined, { outputLength: 0 }, { outputLength: 32 }, { functionName: Buffer.from('x') }]) {
        retired.push({ digest, ...capture(() => crypto.hash(digest, 'abc', options)) });
        retired.push({ digest, ...capture(() => crypto.createHash(digest, options).update('abc').digest('hex')) });
      }
    }
    result.retired = retired;
  }
  console.log(JSON.stringify(result));
}
main().catch(error => { console.error(error); process.exitCode = 1; });
