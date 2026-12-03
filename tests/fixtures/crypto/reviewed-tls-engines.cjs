'use strict';
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');

if (process.argv[2] === undefined) {
  for (const mode of ['normal', 'patched', 'negative']) {
    const child = spawnSync(process.execPath, [...process.execArgv, __filename, mode], { encoding: 'utf8' });
    assert.equal(child.signal, null);
    assert.equal(child.stdout, '');
    if (mode === 'negative') {
      assert.equal(child.status, 1);
      assert.match(child.stderr, /patched SecureContext constructor was not used/);
    } else {
      assert.equal(child.status, 0, child.stderr);
      assert.equal(child.stderr, '');
    }
  }
  process.stdout.write('reviewed-retirement:tls-engines\n');
} else {
  const mode = process.argv[2];
  assert.ok(['normal', 'patched', 'negative'].includes(mode));
  let constructed = 0;
  if (mode !== 'normal') {
    const { internalBinding } = require('internal/test/binding');
    const binding = internalBinding('crypto');
    const NativeSecureContext = binding.SecureContext;
    if (mode === 'patched') {
      binding.SecureContext = function() {
        constructed++;
        const context = new NativeSecureContext();
        context.setEngineKey = undefined;
        context.setClientCertEngine = undefined;
        return context;
      };
    }
  }
  const tls = require('node:tls');
  const expected = { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION',
    message: 'TLS engine keys is not supported by this Node.js build' };
  const options = [
    { privateKeyEngine: 'engine', privateKeyIdentifier: 'key' },
    { clientCertEngine: 'Cannonmouth' },
  ];
  for (const option of options) assert.throws(() => tls.createSecureContext(option), expected);
  assert.ok(tls.createSecureContext());
  if (mode !== 'normal') assert.equal(constructed, 3, 'patched SecureContext constructor was not used');
}
