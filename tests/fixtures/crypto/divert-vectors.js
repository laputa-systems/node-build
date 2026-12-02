'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { promisify } = require('node:util');

const marker = process.env.GRAVIOLA_SHIM_MARKER;
const fixtures = process.argv[2];
const hex = (text) => Buffer.from(text, 'hex');
const results = {};
let consumed = 0;

function drainMarker() {
  if (!marker) return [];
  let text = '';
  try {
    text = fs.readFileSync(marker, 'utf8');
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  const fresh = text.slice(consumed);
  consumed = text.length;
  return fresh.split('\n').filter(Boolean);
}

async function run(name, operation) {
  drainMarker();
  const result = { output: null, error: null, tags: [] };
  try {
    result.output = Buffer.from(await operation()).toString('hex');
  } catch (error) {
    const code = typeof error.code === 'string' ? error.code : error instanceof DOMException ? error.name : null;
    result.error = { code, message: String(error.message) };
  }
  result.tags = drainMarker();
  results[name] = result;
}

const pattern = Buffer.alloc(1 << 20);
for (let index = 0; index < pattern.length; index++) pattern[index] = (index * 31 + 7) & 0xff;
const chunkSizes = [1, 63, 64, 65, 4095, 100003];

function streamed(update) {
  let offset = 0;
  let index = 0;
  while (offset < pattern.length) {
    const size = chunkSizes[index++ % chunkSizes.length];
    update(pattern.subarray(offset, offset + size));
    offset += size;
  }
}

const gcmKey128 = hex('feffe9928665731c6d6a8f9467308308');
const gcmKey256 = hex('feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308');
const gcmIv = hex('cafebabefacedbaddecaf888');
const gcmAad = hex('feedfacedeadbeeffeedfacedeadbeefabaddad2');
const gcmPlain = hex(
  'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72' +
  '1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39');
const gcm128Cipher = hex(
  '42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e' +
  '21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091');
const gcm128Tag = hex('5bc94fbc3221a5db94fae95ae7121a47');
const gcm256Cipher = hex(
  '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa' +
  '8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662');
const gcm256Tag = hex('76fc6ece0f4e1768cddf8853bb2d551b');
const chachaKey = hex('808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f');
const chachaNonce = hex('070000004041424344454647');
const chachaAad = hex('50515253c0c1c2c3c4c5c6c7');
const chachaPlain = Buffer.from(
  "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
const chachaCipher = hex(
  'd31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6' +
  '3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36' +
  '92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc' +
  '3ff4def08e4b7a9de576d26586cec64b6116');
const chachaTag = hex('1ae10b594f09e26a7e902ecbd0600691');

function seal(algorithm, key, iv, aad, plain, options) {
  const cipher = crypto.createCipheriv(algorithm, key, iv, options);
  cipher.setAAD(aad);
  const body = Buffer.concat([cipher.update(plain), cipher.final()]);
  return Buffer.concat([body, cipher.getAuthTag()]);
}

function sealStream(algorithm, key, iv, aad, plain, options) {
  const cipher = crypto.createCipheriv(algorithm, key, iv, options);
  cipher.setAAD(aad);
  const output = [];
  for (let offset = 0; offset < plain.length; offset += 7) {
    const chunk = plain.subarray(offset, offset + 7);
    const encrypted = cipher.update(chunk);
    if (encrypted.length !== chunk.length) throw new Error('encryption did not stream');
    output.push(encrypted);
  }
  const final = cipher.final();
  if (final.length !== 0) throw new Error('unexpected final ciphertext');
  return Buffer.concat([...output, final, cipher.getAuthTag()]);
}

function open(algorithm, key, iv, aad, body, tag, options) {
  const decipher = crypto.createDecipheriv(algorithm, key, iv, options);
  decipher.setAAD(aad);
  if (tag !== null) decipher.setAuthTag(tag);
  const early = decipher.update(body);
  if (early.length !== 0) {
    throw Object.assign(new Error('plaintext released before authentication'), { code: 'EARLY_RELEASE' });
  }
  return Buffer.concat([early, decipher.final()]);
}

const rfc4231Key = Buffer.from('Jefe');
const rfc4231Data = Buffer.from('what do ya want for nothing?');
const hkdfIkm = Buffer.alloc(22, 0x0b);
const hkdfSalt = hex('000102030405060708090a0b0c');
const hkdfInfo = hex('f0f1f2f3f4f5f6f7f8f9');

async function main() {
  for (const algorithm of ['sha256', 'sha384', 'sha512', 'sha3-256', 'sha3-512']) {
    await run(`${algorithm}-abc`, () => crypto.createHash(algorithm).update('abc').digest());
    await run(`${algorithm}-stream`, () => {
      const hash = crypto.createHash(algorithm);
      streamed((chunk) => hash.update(chunk));
      return hash.digest();
    });
  }
  await run('sha256-copy', () => {
    const hash = crypto.createHash('sha256').update('a');
    return hash.copy().update('bc').digest();
  });
  await run('sha256-oneshot', () => crypto.hash('sha256', 'abc', 'buffer'));
  await run('sha384-subtle', () => crypto.subtle.digest('SHA-384', Buffer.from('abc')));

  for (const algorithm of ['sha256', 'sha384', 'sha512']) {
    await run(`hmac-${algorithm}-rfc4231-2`,
              () => crypto.createHmac(algorithm, rfc4231Key).update(rfc4231Data).digest());
  }
  await run('hmac-sha256-rfc4231-6', () => crypto.createHmac('sha256', Buffer.alloc(131, 0xaa))
    .update('Test Using Larger Than Block-Size Key - Hash Key First').digest());
  await run('hmac-sha512-stream', () => {
    const hmac = crypto.createHmac('sha512', pattern.subarray(0, 200));
    streamed((chunk) => hmac.update(chunk));
    return hmac.digest();
  });
  await run('hmac-sha256-subtle', async () => {
    const key = await crypto.subtle.importKey('raw', rfc4231Key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return crypto.subtle.sign('HMAC', key, rfc4231Data);
  });

  const rsaPrivate = crypto.createPrivateKey({
    key: fs.readFileSync(path.join(fixtures, 'oaep-rsa-private.der')), format: 'der', type: 'pkcs1',
  });
  const rsaPublic = crypto.createPublicKey(rsaPrivate);
  const rsaLabel = Buffer.from(Array.from({ length: 20 }, (_, index) => index));
  const rsaVector = fs.readFileSync(path.join(fixtures, 'oaep-wycheproof-9.ct'));
  await run('rsa-oaep-wycheproof', () => crypto.privateDecrypt({
    key: rsaPrivate, oaepHash: 'sha256', mgf1Hash: 'sha1', oaepLabel: rsaLabel,
  }, rsaVector));
  await run('rsa-oaep-classic', () => {
    const options = { oaepHash: 'sha256', oaepLabel: rsaLabel };
    const ciphertext = crypto.publicEncrypt({ key: rsaPublic, ...options }, Buffer.from('owned OAEP'));
    return crypto.privateDecrypt({ key: rsaPrivate, ...options }, ciphertext);
  });
  await run('rsa-oaep-webcrypto', async () => {
    const algorithm = { name: 'RSA-OAEP', hash: 'SHA-256' };
    const pub = await crypto.subtle.importKey('spki', rsaPublic.export({ type: 'spki', format: 'der' }),
                                              algorithm, false, ['encrypt']);
    const priv = await crypto.subtle.importKey('pkcs8', rsaPrivate.export({ type: 'pkcs8', format: 'der' }),
                                               algorithm, false, ['decrypt']);
    const ciphertext = await crypto.subtle.encrypt({ name: 'RSA-OAEP', label: rsaLabel }, pub,
                                                    Buffer.from('owned OAEP'));
    return crypto.subtle.decrypt({ name: 'RSA-OAEP', label: rsaLabel }, priv, ciphertext);
  });
  await run('rsa-oaep-wrong-label', () => crypto.privateDecrypt({
    key: rsaPrivate, oaepHash: 'sha256', mgf1Hash: 'sha1', oaepLabel: Buffer.from('wrong'),
  }, rsaVector));
  await run('aes-128-gcm-stream', () => sealStream('aes-128-gcm', gcmKey128, gcmIv, gcmAad, gcmPlain));
  await run('aes-256-gcm-stream', () => sealStream('aes-256-gcm', gcmKey256, gcmIv, gcmAad, gcmPlain));
  await run('chacha20-poly1305-stream', () => sealStream('chacha20-poly1305', chachaKey, chachaNonce,
                                                        chachaAad, chachaPlain, { authTagLength: 16 }));
  await run('aes-128-gcm-encrypt', () => seal('aes-128-gcm', gcmKey128, gcmIv, gcmAad, gcmPlain));
  await run('aes-128-gcm-decrypt', () => open('aes-128-gcm', gcmKey128, gcmIv, gcmAad, gcm128Cipher, gcm128Tag));
  await run('aes-256-gcm-encrypt', () => seal('aes-256-gcm', gcmKey256, gcmIv, gcmAad, gcmPlain));
  await run('aes-256-gcm-decrypt', () => open('aes-256-gcm', gcmKey256, gcmIv, gcmAad, gcm256Cipher, gcm256Tag));
  await run('chacha20-poly1305-encrypt',
            () => seal('chacha20-poly1305', chachaKey, chachaNonce, chachaAad, chachaPlain, { authTagLength: 16 }));
  await run('chacha20-poly1305-decrypt', () => open('chacha20-poly1305', chachaKey, chachaNonce, chachaAad,
                                                     chachaCipher, chachaTag, { authTagLength: 16 }));
  await run('aes-256-gcm-subtle-encrypt', async () => {
    const key = await crypto.subtle.importKey('raw', gcmKey256, 'AES-GCM', false, ['encrypt']);
    return crypto.subtle.encrypt({ name: 'AES-GCM', iv: gcmIv, additionalData: gcmAad }, key, gcmPlain);
  });
  await run('aes-256-gcm-subtle-decrypt', async () => {
    const key = await crypto.subtle.importKey('raw', gcmKey256, 'AES-GCM', false, ['decrypt']);
    return crypto.subtle.decrypt({ name: 'AES-GCM', iv: gcmIv, additionalData: gcmAad }, key,
                                 Buffer.concat([gcm256Cipher, gcm256Tag]));
  });
  await run('chacha20-poly1305-subtle-encrypt', async () => {
    const key = await crypto.subtle.importKey('raw-secret', chachaKey, 'ChaCha20-Poly1305', false, ['encrypt']);
    return crypto.subtle.encrypt({ name: 'ChaCha20-Poly1305', iv: chachaNonce, additionalData: chachaAad },
                                 key, chachaPlain);
  });

  const cbcIv = hex('000102030405060708090a0b0c0d0e0f');
  const cbcPlain = hex('6bc1bee22e409f96e93d7e117393172a');
  for (const [bits, keyHex, firstBlock] of [
    [128, '2b7e151628aed2a6abf7158809cf4f3c', '7649abac8119b246cee98e9b12e9197d'],
    [192, '8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b', '4f021db243bc633d7178183a9fa071e8'],
    [256, '603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4', 'f58c4c04d6e5f1ba779eabfb5f7bfbd6'],
  ]) {
    const key = hex(keyHex);
    const algorithm = `aes-${bits}-cbc`;
    await run(`${algorithm}-stream`, () => {
      const cipher = crypto.createCipheriv(algorithm, key, cbcIv).setAutoPadding(false);
      const first = cipher.update(cbcPlain.subarray(0, 7));
      const second = cipher.update(cbcPlain.subarray(7));
      if (first.length !== 0 || second.length !== 16) throw new Error('incorrect update lengths');
      return Buffer.concat([first, second, cipher.final()]);
    });
    await run(`${algorithm}-decrypt`, () => {
      const cipher = crypto.createDecipheriv(algorithm, key, cbcIv).setAutoPadding(false);
      return Buffer.concat([cipher.update(hex(firstBlock)), cipher.final()]);
    });
    await run(`${algorithm}-subtle`, async () => {
      const imported = await crypto.subtle.importKey('raw', key, 'AES-CBC', false, ['encrypt', 'decrypt']);
      const sealed = await crypto.subtle.encrypt({ name: 'AES-CBC', iv: cbcIv }, imported, cbcPlain);
      const opened = await crypto.subtle.decrypt({ name: 'AES-CBC', iv: cbcIv }, imported, sealed);
      if (!Buffer.from(opened).equals(cbcPlain)) throw new Error('incorrect CBC plaintext');
      return sealed;
    });
    await run(`${algorithm}-bad-padding`, () => {
      const cipher = crypto.createDecipheriv(algorithm, key, cbcIv);
      cipher.update(hex(firstBlock));
      return cipher.final();
    });
  }

  const argonOptions = {
    message: Buffer.alloc(32, 1), nonce: Buffer.alloc(16, 2), secret: Buffer.alloc(8, 3),
    associatedData: Buffer.alloc(12, 4), parallelism: 4, memory: 32, passes: 3, tagLength: 32,
  };
  for (const name of ['argon2d', 'argon2i', 'argon2id']) {
    await run(`${name}-rfc9106`, () => crypto.argon2Sync(name, argonOptions));
  }
  await run('argon2id-async', () => promisify(crypto.argon2)('argon2id', argonOptions));
  await run('argon2id-long-data', () => crypto.argon2Sync('argon2id', {
    message: 'p', nonce: '12345678', parallelism: 1, memory: 32, passes: 1,
    tagLength: 32, associatedData: Buffer.alloc(33, 3),
  }));
  await run('argon2id-subtle', async () => {
    const key = await crypto.subtle.importKey('raw-secret', argonOptions.message, 'Argon2id', false, ['deriveBits']);
    return crypto.subtle.deriveBits({ name: 'Argon2id', nonce: argonOptions.nonce,
      parallelism: 4, memory: 32, passes: 3, secretValue: argonOptions.secret,
      associatedData: argonOptions.associatedData }, key, 256);
  });

  await run('random-bytes', () => crypto.randomBytes(64));
  await run('random-subtle', () => crypto.getRandomValues(new Uint8Array(64)));

  await run('pbkdf2-sha256-rfc7914-1', () => crypto.pbkdf2Sync('passwd', 'salt', 1, 64, 'sha256'));
  await run('pbkdf2-sha256-rfc7914-2', () => crypto.pbkdf2Sync('Password', 'NaCl', 80000, 64, 'sha256'));
  await run('pbkdf2-sha256-async', () => promisify(crypto.pbkdf2)('passwd', 'salt', 1, 64, 'sha256'));
  await run('pbkdf2-sha384-stream', () => crypto.pbkdf2Sync(pattern.subarray(0, 97), pattern.subarray(97, 160),
                                                              3, 100, 'sha384'));
  await run('pbkdf2-sha512-stream', () => crypto.pbkdf2Sync(pattern.subarray(0, 300), pattern.subarray(300, 333),
                                                              5, 130, 'sha512'));
  await run('scrypt-rfc7914-1', () => crypto.scryptSync('', '', 64, { N: 16, r: 1, p: 1 }));
  await run('scrypt-rfc7914-2', () => crypto.scryptSync('password', 'NaCl', 64, { N: 1024, r: 8, p: 16 }));
  await run('scrypt-maxmem-exact', () => crypto.scryptSync('a', 'b', 16, { N: 16384, r: 8, p: 1, maxmem: 16780288 }));
  await run('hkdf-sha256-rfc5869-1', () => crypto.hkdfSync('sha256', hkdfIkm, hkdfSalt, hkdfInfo, 42));
  await run('hkdf-sha256-rfc5869-3', () => crypto.hkdfSync('sha256', hkdfIkm, '', '', 42));
  await run('hkdf-sha512-stream', () => crypto.hkdfSync('sha512', pattern.subarray(0, 80), pattern.subarray(80, 160),
                                                          pattern.subarray(160, 240), 255));
  await run('hkdf-sha256-subtle', async () => {
    const key = await crypto.subtle.importKey('raw', hkdfIkm, 'HKDF', false, ['deriveBits']);
    return crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: hkdfSalt, info: hkdfInfo }, key, 336);
  });

  await run('rsa-sha256-digestinfo', () => {
    const privateKey = crypto.createPrivateKey(fs.readFileSync(path.join(fixtures, 'test-key.pem')));
    const publicKey = crypto.createPublicKey(fs.readFileSync(path.join(fixtures, 'test-cert.pem')));
    const signature = crypto.createSign('sha256').update('abc').sign(privateKey);
    if (!crypto.verify('sha256', Buffer.from('abc'), publicKey, signature)) {
      throw Object.assign(new Error('signature does not verify'), { code: 'BAD_SIGNATURE' });
    }
    return crypto.publicDecrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, signature);
  });

  await run('sha1-abc', () => crypto.createHash('sha1').update('abc').digest());
  await run('md5-abc', () => crypto.createHash('md5').update('abc').digest());
  await run('hmac-sha1-rfc2202-2', () => crypto.createHmac('sha1', rfc4231Key).update(rfc4231Data).digest());
  await run('pbkdf2-sha1-rfc6070-1', () => crypto.pbkdf2Sync('password', 'salt', 1, 20, 'sha1'));
  await run('pbkdf2-sha1-rfc6070-2', () => crypto.pbkdf2Sync('password', 'salt', 2, 20, 'sha1'));
  await run('hkdf-sha1-rfc5869-4',
            () => crypto.hkdfSync('sha1', Buffer.alloc(11, 0x0b), hkdfSalt, hkdfInfo, 42));

  await run('sha224-refused', () => crypto.createHash('sha224').update('abc').digest());
  await run('sha3-384-refused', () => crypto.createHash('sha3-384').update('abc').digest());
  await run('shake256-refused', () => crypto.createHash('shake256').update('abc').digest());
  await run('sha512-256-oneshot-refused', () => crypto.hash('sha512-256', 'abc', 'buffer'));
  for (const name of ['sha3-256', 'sha3-512']) {
    await run(`${name}-copy`, () => {
      const original = crypto.createHash(name).update('a');
      const copied = original.copy();
      return Buffer.concat([copied.update('bc').digest(), original.update('d').digest()]);
    });
  }
  await run('hmac-sha224-refused', () => crypto.createHmac('sha224', rfc4231Key).update(rfc4231Data).digest());
  await run('hmac-sha3-256-refused', () => crypto.createHmac('sha3-256', rfc4231Key).update(rfc4231Data).digest());
  await run('pbkdf2-sha224-refused', () => crypto.pbkdf2Sync('passwd', 'salt', 1, 32, 'sha224'));
  await run('hkdf-sha224-refused', () => crypto.hkdfSync('sha224', hkdfIkm, hkdfSalt, hkdfInfo, 42));
  await run('aes-256-gcm-iv16-refused', () => seal('aes-256-gcm', gcmKey256, Buffer.alloc(16), gcmAad, gcmPlain));
  await run('aes-128-gcm-iv16-decrypt-refused',
            () => open('aes-128-gcm', gcmKey128, Buffer.alloc(16), gcmAad, gcm128Cipher, gcm128Tag));
  await run('aes-192-gcm-refused', () => seal('aes-192-gcm', Buffer.alloc(24), gcmIv, gcmAad, gcmPlain));
  await run('aes-256-gcm-tag12-refused',
            () => seal('aes-256-gcm', gcmKey256, gcmIv, gcmAad, gcmPlain, { authTagLength: 12 }));
  await run('aes-256-gcm-subtle-tag96-refused', async () => {
    const key = await crypto.subtle.importKey('raw', gcmKey256, 'AES-GCM', false, ['encrypt']);
    return crypto.subtle.encrypt({ name: 'AES-GCM', iv: gcmIv, tagLength: 96 }, key, gcmPlain);
  });
  const tampered = Buffer.from(gcm256Tag);
  tampered[0] ^= 1;
  await run('aes-256-gcm-tampered-refused',
            () => open('aes-256-gcm', gcmKey256, gcmIv, gcmAad, gcm256Cipher, tampered));
  await run('aes-256-gcm-missing-tag-refused',
            () => open('aes-256-gcm', gcmKey256, gcmIv, gcmAad, gcm256Cipher, null));
  await run('scrypt-n3-refused', () => crypto.scryptSync('a', 'b', 16, { N: 3 }));
  await run('scrypt-maxmem-short-refused',
            () => crypto.scryptSync('a', 'b', 16, { N: 16384, r: 8, p: 1, maxmem: 16780287 }));

  process.stdout.write(JSON.stringify(results));
}

main().catch((error) => {
  process.stderr.write(`${error.stack}\n`);
  process.exit(1);
});
