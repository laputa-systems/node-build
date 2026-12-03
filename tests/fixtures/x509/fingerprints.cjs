'use strict';
const assert = require('node:assert/strict');
const { X509Certificate, createHash } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const root = path.join(__dirname, '..');
const pem = fs.readFileSync(path.join(root, 'test-cert.pem'));
const dsa = fs.readFileSync(path.join(__dirname, 'dsa-selfsigned.pem'));
const original = new X509Certificate(pem).raw;
function contents(bytes, offset = 0) {
  let start = offset + 1;
  let length = bytes[start++];
  if (length & 0x80) {
    const count = length & 0x7f;
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + bytes[start++];
  }
  return { start, end: start + length };
}
function sequence(body) {
  assert.ok(body.length < 65536);
  return Buffer.concat([Buffer.from([0x30, 0x82, body.length >> 8, body.length & 255]), body]);
}
const outer = contents(original);
const tbs = contents(original, outer.start);
let pos = tbs.start;
if (original[pos] === 0xa0) pos = contents(original, pos).end;
pos = contents(original, pos).end; // serial
pos = contents(original, pos).end; // signature algorithm
const issuer = contents(original, pos);
const indefiniteIssuer = Buffer.concat([Buffer.from([0x30, 0x80]), original.subarray(issuer.start, issuer.end), Buffer.from([0, 0])]);
const ber = sequence(Buffer.concat([sequence(Buffer.concat([original.subarray(tbs.start, pos), indefiniteIssuer,
  original.subarray(issuer.end, tbs.end)])), original.subarray(tbs.end, outer.end)]));
const outerBer = Buffer.concat([Buffer.from([0x30, 0x80]), original.subarray(outer.start, outer.end), Buffer.from([0, 0])]);
const inputs = [pem, original, Buffer.concat([Buffer.from('prefix\n'), pem]), outerBer, ber, dsa];
const results = [];
for (const input of inputs) {
  const cert = new X509Certificate(input);
  const legacy = cert.toLegacyObject();
  const raw = cert.raw;
  const row = { raw: raw.toString('hex') };
  for (const [field, alg] of [['fingerprint', 'sha1'], ['fingerprint256', 'sha256'], ['fingerprint512', 'sha512']]) {
    const expected = createHash(alg).update(raw).digest('hex').toUpperCase().match(/../g).join(':');
    assert.equal(cert[field], expected, field);
    assert.equal(legacy[field], expected, `legacy ${field}`);
    row[field] = cert[field];
  }
  results.push(row);
}
console.log(JSON.stringify(results));
