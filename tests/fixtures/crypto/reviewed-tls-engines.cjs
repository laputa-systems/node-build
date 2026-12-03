'use strict';
const assert = require('node:assert/strict');
const { internalBinding } = require('internal/test/binding');
const binding = internalBinding('crypto');
const NativeSecureContext = binding.SecureContext;
const tls = require('node:tls');
const expected = { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION',
  message: 'TLS engine keys is not supported by this Node.js build' };
const options = [
  { privateKeyEngine: 'engine', privateKeyIdentifier: 'key' },
  { clientCertEngine: 'Cannonmouth' },
];
for (const option of options) assert.throws(() => tls.createSecureContext(option), expected);
assert.ok(tls.createSecureContext());
binding.SecureContext = function() {
  const context = new NativeSecureContext();
  context.setEngineKey = undefined;
  context.setClientCertEngine = undefined;
  return context;
};
for (const option of options) assert.throws(() => tls.createSecureContext(option), expected);
assert.ok(tls.createSecureContext());
process.stdout.write('reviewed-retirement:tls-engines\n');
