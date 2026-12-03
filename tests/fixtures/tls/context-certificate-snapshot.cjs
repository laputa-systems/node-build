'use strict';
const assert = require('node:assert/strict');
const { X509Certificate } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const read = (file) => fs.readFileSync(path.join(__dirname, file));
for (const leaf of [read('server.pem'), read('../test-cert.pem')]) {
  const expected = new X509Certificate(leaf).raw;
  for (const prefix of ['', 'comment\n']) {
    const ctx = tls.createSecureContext({ cert: Buffer.concat([Buffer.from(prefix), leaf]) }).context;
    assert.deepEqual(ctx.getCertificate(), expected);
    const first = ctx.getCertificate();
    first.fill(0);
    assert.deepEqual(ctx.getCertificate(), expected);
    assert.throws(() => ctx.setCert('not a certificate'));
    assert.equal(ctx.getCertificate(), null);
    ctx.setCert(leaf);
    assert.deepEqual(ctx.getCertificate(), expected);
  }
}
