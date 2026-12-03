'use strict';
const { subtle } = require('node:crypto');
const assert = require('node:assert/strict');
(async()=>{
 for(const namedCurve of ['P-256','P-384']){
  const s=await subtle.generateKey({name:'ECDSA',namedCurve},true,['sign','verify']);
  const msg=new TextEncoder().encode('message'); const sig=await subtle.sign({name:'ECDSA',hash:'SHA-256'},s.privateKey,msg);
  assert(await subtle.verify({name:'ECDSA',hash:'SHA-256'},s.publicKey,sig,msg));
  assert(!(await subtle.verify({name:'ECDSA',hash:'SHA-256'},s.publicKey,sig,new Uint8Array([0]))));
  const a=await subtle.generateKey({name:'ECDH',namedCurve},true,['deriveBits']);
  const b=await subtle.generateKey({name:'ECDH',namedCurve},true,['deriveBits']);
  const bits=namedCurve==='P-256'?256:384;
  const x=await subtle.deriveBits({name:'ECDH',public:b.publicKey},a.privateKey,bits);
  const y=await subtle.deriveBits({name:'ECDH',public:a.publicKey},b.privateKey,bits);
  assert.deepEqual(Buffer.from(x),Buffer.from(y));
  for (const format of ['pkcs8','spki','raw']) {
    const binary = await subtle.exportKey(format, format === 'pkcs8' ? s.privateKey : s.publicKey);
    const usages = format === 'pkcs8' ? ['sign'] : ['verify'];
    const restored = await subtle.importKey(format,binary,{name:'ECDSA',namedCurve},true,usages);
    assert.equal(restored.type, format === 'pkcs8' ? 'private' : 'public');
  }
  const jwk=await subtle.exportKey('jwk',s.privateKey);
  const copy=await subtle.importKey('jwk',jwk,{name:'ECDSA',namedCurve},true,['sign']);
  assert(await subtle.verify({name:'ECDSA',hash:'SHA-256'},s.publicKey,await subtle.sign({name:'ECDSA',hash:'SHA-256'},copy,msg),msg));
 }
 console.log('ok');
})().catch(e=>{console.error(e);process.exitCode=1});
