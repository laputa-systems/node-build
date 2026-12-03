'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { X509Certificate } = require('node:crypto');
const dir = process.argv[2];
const read = name => fs.readFileSync(path.join(dir, name));
const [leafPem, intermediatePem] = read('chain.pem').toString().match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
const leaf = new X509Certificate(leafPem);
const intermediate = new X509Certificate(intermediatePem);
const root = new X509Certificate(read('ca.pem'));
const sha3 = new X509Certificate(read('sha3-self.pem'));
const wrongId = Buffer.from(intermediate.raw);
const id = Buffer.from('8f7ece70f9d2fd75719165c6672eb0a72acb5734', 'hex');
const idIndex = wrongId.indexOf(id);
if (idIndex < 0) throw new Error('key identifier missing');
wrongId[idIndex] ^= 1;
const wrongUsage = Buffer.from(intermediate.raw);
const usage = Buffer.from('03020106', 'hex');
const usageIndex = wrongUsage.indexOf(usage);
if (usageIndex < 0) throw new Error('key usage missing');
wrongUsage[usageIndex + 2] = 0;
wrongUsage[usageIndex + 3] = 0x80;
const malformedUnrelated = Buffer.from(leaf.raw);
const authority = Buffer.from('0603551d23', 'hex');
const authorityIndex = malformedUnrelated.indexOf(authority);
if (authorityIndex < 0) throw new Error('authority identifier missing');
malformedUnrelated[authorityIndex + authority.length - 1] = 0x24;
const unsupported = Buffer.from(new X509Certificate(read('direct.pem')).raw);
const rsaSha256 = Buffer.from('06092a864886f70d01010b', 'hex');
let signatureOffset = -1;
let signatureCount = 0;
while ((signatureOffset = unsupported.indexOf(rsaSha256, signatureOffset + 1)) >= 0) {
  unsupported[signatureOffset + rsaSha256.length - 1] = 0x04;
  signatureCount++;
}
if (signatureCount !== 2) throw new Error('signature identifiers missing');
const fallback = new X509Certificate(unsupported);
const malformedAuthority = Buffer.from(leaf.raw);
malformedAuthority[authorityIndex + authority.length + 2] = 0x31;
const wrongSignature = Buffer.from(leaf.raw);
wrongSignature[wrongSignature.length - 1] ^= 1;
const cases = {
  issued: () => leaf.checkIssued(intermediate),
  root: () => intermediate.checkIssued(root),
  self: () => root.checkIssued(root),
  wrongRoot: () => leaf.checkIssued(root),
  reversed: () => intermediate.checkIssued(leaf),
  wrongId: () => leaf.checkIssued(new X509Certificate(wrongId)),
  wrongUsage: () => leaf.checkIssued(new X509Certificate(wrongUsage)),
  sha3: () => sha3.checkIssued(sha3),
  unsupported: () => fallback.checkIssued(fallback),
  unrelated: () => new X509Certificate(malformedUnrelated).checkIssued(intermediate),
  authority: () => new X509Certificate(malformedAuthority).checkIssued(intermediate),
  badSignature: () => new X509Certificate(wrongSignature).checkIssued(intermediate),
  invalid: () => { try { leaf.checkIssued(null); } catch (error) { return error.code; } },
};
const selected = process.argv[3];
console.log(JSON.stringify(selected ? cases[selected]() : Object.values(cases).map(run => run())));
