'use strict';
const c=require('node:crypto'); const kp=c.generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const other=c.generateKeyPairSync('ec',{namedCurve:'secp384r1'});
for (const [name,f] of Object.entries({
 publicEncrypt:()=>c.publicEncrypt(kp.publicKey,Buffer.from('x')),
 privateDecrypt:()=>c.privateDecrypt(kp.privateKey,Buffer.from('x')),
 diffWrongCurve:()=>c.diffieHellman({privateKey:kp.privateKey,publicKey:other.publicKey}),
 diffWrongType:()=>c.diffieHellman({privateKey:kp.privateKey,publicKey:c.generateKeyPairSync('x25519').publicKey}),
 malformedDer:()=>c.verify('sha256',Buffer.from('x'),kp.publicKey,Buffer.from('bad')),
 malformedP1363:()=>c.verify('sha256',Buffer.from('x'),{key:kp.publicKey,dsaEncoding:'ieee-p1363'},Buffer.from('bad')),
 signPublic:()=>c.sign('sha256',Buffer.from('x'),kp.publicKey),
})) { try { const v=f();console.log(name,'ok',String(v)); } catch(e){ console.log(name,'error',e.code); } }
