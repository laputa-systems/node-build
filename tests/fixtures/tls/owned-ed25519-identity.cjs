'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const tls = require('node:tls');
const fs = require('node:fs');
const path = require('node:path');

function tlv(tag, bytes) {
  const n = bytes.length;
  const size = n < 128 ? Buffer.from([n]) : n < 256 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 255]);
  return Buffer.concat([Buffer.from([tag]), size, bytes]);
}
const seq = (...parts) => tlv(0x30, Buffer.concat(parts));
const algorithm = Buffer.from('300506032b6570', 'hex');
const name = (text) => seq(tlv(0x31, seq(Buffer.from('0603550403', 'hex'), tlv(0x0c, Buffer.from(text)))));
const validity = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('300101000000Z')));
const pair = () => crypto.generateKeyPairSync('ed25519');
function certificate(subject, subjectKey, issuer, issuerKey) {
  const spki = subjectKey.export({format:'der', type:'spki'});
  const tbs = seq(Buffer.from('a003020102020101', 'hex'), algorithm, name(issuer), validity, name(subject), spki);
  return seq(tbs, algorithm, tlv(3, Buffer.concat([Buffer.from([0]), crypto.sign(null, tbs, issuerKey)])));
}
const pem = (der) => `-----BEGIN CERTIFICATE-----\n${der.toString('base64')}\n-----END CERTIFICATE-----\n`;
const ca = pair(), primary = pair(), selected = pair(), client = pair(), wrong = pair();
const caCert = certificate('Test CA', ca.publicKey, 'Test CA', ca.privateKey);
const primaryCert = certificate('primary.test', primary.publicKey, 'Test CA', ca.privateKey);
const selectedCert = certificate('selected.test', selected.publicKey, 'Test CA', ca.privateKey);
const clientCert = certificate('client.test', client.publicKey, 'Test CA', ca.privateKey);
const primaryKey = primary.privateKey.export({format:'pem', type:'pkcs8'});
const encryptedKey = selected.privateKey.export({format:'pem', type:'pkcs8', cipher:'aes-256-cbc', passphrase:'sec\0ret'});
const emptyKey = selected.privateKey.export({format:'pem', type:'pkcs8', cipher:'aes-256-cbc', passphrase:''});
const wrongKey = wrong.privateKey.export({format:'pem', type:'pkcs8'});
const clientKey = client.privateKey.export({format:'pem', type:'pkcs8'});
const rsaCert = fs.readFileSync(path.join(__dirname, '..', 'test-cert.pem'));
const rsaKey = fs.readFileSync(path.join(__dirname, '..', 'test-key.pem'));
assert.doesNotThrow(() => tls.createSecureContext({cert:[pem(primaryCert), rsaCert], key:[primaryKey, rsaKey]}));
assert.throws(() => tls.createSecureContext({cert:pem(primaryCert), key:wrongKey}));
assert.throws(() => tls.createSecureContext({cert:pem(selectedCert), key:encryptedKey, passphrase:'wrong'}),
              {code:'ERR_OSSL_BAD_DECRYPT'});
assert.doesNotThrow(() => tls.createSecureContext({cert:pem(selectedCert), key:emptyKey, passphrase:''}));
const alternate = tls.createSecureContext({cert:pem(selectedCert) + pem(caCert), key:encryptedKey, passphrase:'sec\0ret'});
assert.throws(() => alternate.context.setKey(wrongKey));
if (process.env.NODE_RUSTLS_CONTRACT === '1') {
  for (const [method, args] of [['loadPKCS12', [Buffer.from('invalid')]],
                                 ['setDHParam', [true]],
                                 ['setEngineKey', ['key', 'engine']],
                                 ['setClientCertEngine', ['engine']]]) {
    if (typeof alternate.context[method] === 'function')
      assert.throws(() => alternate.context[method](...args), {code:'ERR_CRYPTO_UNSUPPORTED_OPERATION'});
  }
}

const server = tls.createServer({cert:pem(primaryCert) + pem(caCert), key:primaryKey,
  requestCert:true, rejectUnauthorized:false,
  SNICallback(host, callback) { assert.equal(host, 'selected.test'); callback(null, alternate); }},
  (socket) => { assert.deepEqual(socket.getPeerCertificate().raw, clientCert); socket.end('ok'); });
server.listen(0, '127.0.0.1', () => {
  const socket = tls.connect({host:'127.0.0.1', port:server.address().port,
    servername:'selected.test', rejectUnauthorized:false,
    cert:pem(clientCert) + pem(caCert), key:clientKey});
  let data = '';
  socket.on('secureConnect', () => {
    const peer = socket.getPeerCertificate(true);
    assert.deepEqual(peer.raw, selectedCert);
    assert.deepEqual(peer.issuerCertificate.raw, caCert);
  });
  socket.on('data', (chunk) => { data += chunk; });
  socket.on('end', () => { assert.equal(data, 'ok'); server.close(testReplacedCert); });
  socket.on('error', (error) => { throw error; });
});
server.on('error', (error) => { throw error; });


function testReplacedCert() {
  const context = tls.createSecureContext({cert:pem(primaryCert), key:primaryKey});
  context.context.setCert(rsaCert);
  context.context.setKey(rsaKey);
  const second = tls.createServer({cert:pem(selectedCert), key:encryptedKey, passphrase:'sec\0ret',
    SNICallback(host, callback) { callback(null, context); }}, (socket) => socket.end('new'));
  second.listen(0, '127.0.0.1', () => {
    const socket = tls.connect({host:'127.0.0.1', port:second.address().port,
      servername:'replace.test', rejectUnauthorized:false});
    let data = '';
    socket.on('secureConnect', () => {
      assert.deepEqual(socket.getPeerCertificate().raw, new crypto.X509Certificate(rsaCert).raw);
    });
    socket.on('data', (chunk) => { data += chunk; });
    socket.on('end', () => { assert.equal(data, 'new'); second.close(testReset); });
    socket.on('error', (error) => { throw error; });
  });
  second.on('error', (error) => { throw error; });
}

function testReset(withClose = true) {
  const context = tls.createSecureContext({cert:pem(primaryCert), key:primaryKey});
  if (withClose) context.context.close();
  context.context.init(undefined, 0, 0);
  context.context.setCert(pem(primaryCert));
  const third = tls.createServer({cert:pem(selectedCert), key:encryptedKey, passphrase:'sec\0ret',
    SNICallback(host, callback) { callback(null, context); }});
  third.on('secureConnection', () => { throw new Error('reset identity unexpectedly retained a key'); });
  third.on('tlsClientError', () => {});
  third.listen(0, '127.0.0.1', () => {
    const socket = tls.connect({host:'127.0.0.1', port:third.address().port,
      servername:'reset.test', rejectUnauthorized:false});
    socket.on('secureConnect', () => { throw new Error('reset identity unexpectedly completed TLS'); });
    socket.on('error', () => { third.close(() => { if (withClose) testReset(false); }); });
  });
  third.on('error', (error) => { throw error; });
}
