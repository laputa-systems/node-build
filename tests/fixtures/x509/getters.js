'use strict';
const fs = require('fs');
const assert = require('node:assert/strict');
const { X509Certificate } = require('crypto');
for (const file of process.argv.slice(2)) {
  const bytes = fs.readFileSync(file);
  const blocks = bytes.toString('utf8').match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) || [];
  if (file.endsWith('.cer') && blocks.length === 0) blocks.push(bytes);
  for (const block of blocks) {
    try {
      const cert = new X509Certificate(block);
      if (file.endsWith('invalid-integer-name.cer')) assert.fail('accepted an INTEGER name attribute');
      if (file.endsWith('malformed-san.cer')) {
        assert.throws(() => cert.subjectAltName, { code: 'ERR_CRYPTO_OPERATION_FAILED' });
        assert.equal(cert.toLegacyObject().subjectaltname, 'DNS:');
      }
      const fields = ['subject', 'issuer', 'subjectAltName', 'infoAccess', 'validFrom', 'validTo', 'serialNumber', 'fingerprint', 'fingerprint256', 'fingerprint512', 'validFromDate', 'validToDate', 'keyUsage', 'ca', 'raw', 'extensions', 'tbs', 'subjectName', 'issuerName', 'signatureAlgorithm', 'signatureAlgorithmOid', 'signature', 'version'];
      const values = fields.map((field) => {
        try { return { value: cert[field] }; }
        catch (error) { return { error: error.code }; }
      });
      values.push({ value: cert.toString() });
      try { const legacy = cert.toLegacyObject(); values.push({ value: legacy.subject }, { value: legacy.issuer }, { value: legacy }); }
      catch (error) { values.push({ error: error.code }); }
      console.log(JSON.stringify(values));
    } catch (error) {
      if (file.endsWith('varied-name.cer')) throw error;
      if (file.endsWith('invalid-integer-name.cer')) assert.equal(error.code, 'ERR_OSSL_PEM_NO_START_LINE');
      console.log(JSON.stringify({ error: error.code }));
    }
  }
}
