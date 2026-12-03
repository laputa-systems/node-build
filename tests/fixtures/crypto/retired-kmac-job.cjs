'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

(async () => {
  const retired = { name: 'NotSupportedError', message: 'Unrecognized algorithm name' };
  const key = await crypto.subtle.importKey('raw', new Uint8Array(16),
                                            { name: 'HMAC', hash: 'SHA-256' }, true, ['sign', 'verify']);
  const data = new Uint8Array([1, 2, 3]);
  for (const name of ['KMAC128', 'kmac128', 'KMAC-128', 'KMAC256', 'kmac256', 'KMAC-256']) {
    assert.equal(SubtleCrypto.supports('generateKey', { name, length: 128 }), false);
    await assert.rejects(crypto.subtle.generateKey({ name, length: 128 }, true, ['sign']), retired);
    await assert.rejects(crypto.subtle.importKey('raw-secret', new Uint8Array(16), { name }, true, ['sign']), retired);
    await assert.rejects(crypto.subtle.sign({ name, outputLength: 128 }, key, data), retired);
    await assert.rejects(crypto.subtle.verify({ name, outputLength: 128 }, key, new Uint8Array(16), data), retired);
  }
  const macs = crypto.getMacs();
  assert.equal(macs.some((name) => name.includes('kmac')), false);
  const unsupported = macs.length === 0 ?
    { code: 'ERR_CRYPTO_MAC_NOT_SUPPORTED', message: 'MAC is not supported' } :
    { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION', message: 'KMAC is not supported by this Node.js build' };
  for (const name of ['KMAC128', 'kmac-128', 'KMAC256', 'kmac-256',
                       '2.16.840.1.101.3.4.2.19', '2.16.840.1.101.3.4.2.20']) {
    assert.throws(() => crypto.createMac(name, Buffer.alloc(16)), unsupported);
  }
  if (macs.length === 0) {
    assert.throws(() => crypto.createMac('not-a-mac', Buffer.alloc(16)), unsupported);
  } else {
    assert.throws(() => crypto.createMac('not-a-mac', Buffer.alloc(16)), { code: 'ERR_CRYPTO_INVALID_MAC' });
    const mac = crypto.createMac('hmac', Buffer.alloc(16), { digest: 'sha256' });
    assert.equal(mac.update('abc').final('hex'), 'fd7adb152c05ef80dccf50a1fa4c05d5a3ec6da95575fc312ae7c5d091836351');
  }
  const signature = await crypto.subtle.sign('HMAC', key, data);
  assert.equal(await crypto.subtle.verify('HMAC', key, signature, data), true);
})().catch((error) => { console.error(error); process.exitCode = 1; });
