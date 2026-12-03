'use strict';
const c = require('node:crypto');
const assert = require('node:assert/strict');
const { promisify } = require('node:util');
const generate = promisify(c.generateKeyPair);
(async () => {
  for (const curve of ['prime256v1', 'secp384r1']) {
    for (const type of ['pkcs8', 'sec1']) {
      const opts = { namedCurve:curve, publicKeyEncoding:{type:'spki',format:'pem'},
        privateKeyEncoding:{type,format:'pem',cipher:'aes-256-cbc',passphrase:'pass'} };
      const encoded = type === 'pkcs8' ? c.generateKeyPairSync('ec', opts) : await generate('ec', opts);
      const priv = c.createPrivateKey({key:encoded.privateKey,format:'pem',passphrase:'pass'});
      const msg = Buffer.from('encoded');
      assert(c.verify('sha256',msg,encoded.publicKey,c.sign('sha256',msg,priv)));
    }
    const sync = c.generateKeyPairSync('ec', { namedCurve: curve });
    const async = await generate('ec', { namedCurve: curve });
    assert.equal(sync.publicKey.asymmetricKeyType, 'ec');
    assert.equal(sync.privateKey.asymmetricKeyDetails.namedCurve, curve);
    const data = Buffer.from('sample input');
    for (const digest of ['sha256', 'sha384', 'sha512', 'sha3-256']) {
      for (const dsaEncoding of ['der', 'ieee-p1363']) {
        const sig = c.sign(digest, data, { key: sync.privateKey, dsaEncoding });
        assert(c.verify(digest, data, { key: sync.publicKey, dsaEncoding }, sig));
        assert(!c.verify(digest, Buffer.from('bad'), { key: sync.publicKey, dsaEncoding }, sig));
        const streamSig = c.createSign(digest).update(data.subarray(0, 3)).update(data.subarray(3)).sign({ key: sync.privateKey, dsaEncoding });
        assert(c.createVerify(digest).update(data).verify({ key: sync.publicKey, dsaEncoding }, streamSig));
      }
    }
    const secret = c.diffieHellman({ privateKey: sync.privateKey, publicKey: async.publicKey });
    assert(secret.equals(c.diffieHellman({ privateKey: async.privateKey, publicKey: sync.publicKey })));
    const legacyPublic = c.createPublicKey({ key: async.publicKey.export({type:'spki',format:'der'}), type:'spki',format:'der'});
    assert(secret.equals(c.diffieHellman({ privateKey: sync.privateKey, publicKey: legacyPublic })));
    const legacyPrivate = c.createPrivateKey({ key: sync.privateKey.export({type:'pkcs8',format:'der'}), type:'pkcs8',format:'der'});
    assert(secret.equals(c.diffieHellman({ privateKey: legacyPrivate, publicKey: async.publicKey })));
    const kem = c.encapsulate(sync.publicKey);
    assert(kem.sharedKey.equals(c.decapsulate(sync.privateKey, kem.ciphertext)));
    const asyncKem = await new Promise((resolve, reject) => c.encapsulate(sync.publicKey, (e, result) => e ? reject(e) : resolve(result)));
    const asyncSecret = await new Promise((resolve, reject) => c.decapsulate(sync.privateKey, asyncKem.ciphertext, (e, result) => e ? reject(e) : resolve(result)));
    assert(asyncKem.sharedKey.equals(asyncSecret));
    assert.throws(() => c.decapsulate(sync.privateKey, Buffer.alloc(0)));
    if (process.env.NODE_REFERENCE) {
      const { spawnSync } = require('node:child_process');
      const js = `const c=require('crypto');let x='';process.stdin.on('data',b=>x+=b);process.stdin.on('end',()=>{const v=JSON.parse(x),priv=c.createPrivateKey({key:Buffer.from(v.pkcs8,'hex'),format:'der',type:'pkcs8'}),pub=c.createPublicKey(priv),a=c.decapsulate(priv,Buffer.from(v.ct,'hex')),b=c.encapsulate(pub);console.log(JSON.stringify({secret:a.toString('hex'),ct:b.ciphertext.toString('hex'),other:b.sharedKey.toString('hex')}))})`;
      const child = spawnSync(process.env.NODE_REFERENCE, ['-e',js], {input:JSON.stringify({pkcs8:sync.privateKey.export({type:'pkcs8',format:'der'}).toString('hex'),ct:kem.ciphertext.toString('hex')}),encoding:'utf8',timeout:10000});
      assert.equal(child.status,0,child.stderr);
      const result=JSON.parse(child.stdout);
      assert.equal(result.secret,kem.sharedKey.toString('hex'));
      assert.equal(c.decapsulate(sync.privateKey,Buffer.from(result.ct,'hex')).toString('hex'),result.other);
    }
    assert(c.createPublicKey(sync.privateKey).equals(sync.publicKey));
    assert(sync.privateKey.equals(legacyPrivate));
    assert(async.publicKey.equals(legacyPublic));
    for (const [key, type] of [[sync.privateKey,'pkcs8'], [sync.privateKey,'sec1'], [sync.publicKey,'spki']]) {
      for (const format of ['der','pem']) {
        const encoded = key.export({type,format});
        const decoded = type === 'spki' ? c.createPublicKey({key:encoded,type,format}) : c.createPrivateKey({key:encoded,type,format});
        assert((type === 'spki' ? decoded : c.createPublicKey(decoded)).export({type:'spki',format:'der'}).equals(sync.publicKey.export({type:'spki',format:'der'})));
      }
    }
    const rawPrivate = sync.privateKey.export({format:'raw-private'});
    const rawPublic = sync.publicKey.export({format:'raw-public'});
    const privateFromRaw = c.createPrivateKey({key:rawPrivate,format:'raw-private',asymmetricKeyType:'ec',namedCurve:curve});
    const publicFromRaw = c.createPublicKey({key:rawPublic,format:'raw-public',asymmetricKeyType:'ec',namedCurve:curve});
    assert(privateFromRaw.equals(sync.privateKey));
    assert(publicFromRaw.equals(sync.publicKey));
    const jwk = sync.privateKey.export({format:'jwk'});
    assert(c.createPrivateKey({key:jwk,format:'jwk'}).equals(sync.privateKey));
    for (const type of ['pkcs8', 'sec1']) {
      const key = sync.privateKey.export({type,format:'pem',cipher:'aes-256-cbc',passphrase:'pass'});
      assert(c.createPublicKey(c.createPrivateKey({key,format:'pem',passphrase:'pass'})).export({type:'spki',format:'der'}).equals(sync.publicKey.export({type:'spki',format:'der'})));
    }
  }
  const other = c.generateKeyPairSync('ec', {namedCurve:'secp521r1'});
  const sig = c.sign('sha256', Buffer.from('x'), other.privateKey);
  assert(c.verify('sha256', Buffer.from('x'), other.publicKey, sig));
  const ed = c.generateKeyPairSync('ed25519');
  const message = Buffer.from('ed25519 preserved');
  assert(c.verify(null, message, ed.publicKey, c.sign(null, message, ed.privateKey)));
  console.log('ok');
})().catch(e=>{console.error(e);process.exitCode=1});
