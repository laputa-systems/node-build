'use strict';
const assert = require('node:assert/strict');
const c = require('node:crypto');
const { spawnSync } = require('node:child_process');
const reference = process.env.NODE_REFERENCE;
assert(reference);
const message = Buffer.from('encrypted EC interoperability');
const childScript = `
const c=require('node:crypto');let input='';
process.stdin.on('data',x=>input+=x);
process.stdin.on('end',()=>{
 const v=JSON.parse(input),passphrase=Buffer.from(v.password,'base64');
 const key=c.createPrivateKey({key:Buffer.from(v.key,'base64'),format:v.format,type:v.type,passphrase});
 const sig=c.sign('sha256',Buffer.from('encrypted EC interoperability'),key);
 const encrypted=key.export({format:v.format,type:v.type,cipher:v.cipher,passphrase});
 console.log(JSON.stringify({signature:sig.toString('base64'),key:Buffer.from(encrypted).toString('base64')}));
});`;
for (const namedCurve of ['prime256v1', 'secp384r1']) {
  const { privateKey, publicKey } = c.generateKeyPairSync('ec', { namedCurve });
  // Preserve other cipher formats on the existing provider fallback.
  const fallback = privateKey.export({type:'sec1',format:'pem',cipher:'aes-128-cfb',passphrase:'pass'});
  const fallbackKey = c.createPrivateKey({key:fallback,format:'pem',passphrase:'pass'});
  assert(c.verify('sha256',message,publicKey,c.sign('sha256',message,fallbackKey)));
  for (const cipher of ['aes-128-cbc', 'aes-192-cbc', 'aes-256-cbc']) {
    for (const [type, format] of [['pkcs8','der'], ['pkcs8','pem'], ['sec1','pem']]) {
      for (const passphrase of [Buffer.alloc(0), Buffer.from([0, 0x80, 0xff, 1])]) {
        const encrypted = privateKey.export({type,format,cipher,passphrase});
        const direct = c.createPrivateKey({key:encrypted,type,format,passphrase});
        assert(c.verify('sha256', message, publicKey, c.sign('sha256', message, direct)));
        assert.throws(() => c.createPrivateKey({key:encrypted,type,format,passphrase:Buffer.from('wrong')}));
        const input = JSON.stringify({key:Buffer.from(encrypted).toString('base64'),password:passphrase.toString('base64'),type,format,cipher});
        const child = spawnSync(reference, ['-e', childScript], {input,encoding:'utf8',timeout:10000});
        assert.equal(child.status,0,child.stderr);
        const result = JSON.parse(child.stdout);
        assert(c.verify('sha256',message,publicKey,Buffer.from(result.signature,'base64')));
        const stock = c.createPrivateKey({key:Buffer.from(result.key,'base64'),type,format,passphrase});
        assert(c.verify('sha256',message,publicKey,c.sign('sha256',message,stock)));
      }
    }
  }
}
console.log('ok');
