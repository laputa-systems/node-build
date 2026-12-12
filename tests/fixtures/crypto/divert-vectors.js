'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { promisify } = require('node:util');
const { spawnSync } = require('node:child_process');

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
  for (const algorithm of ['sha256', 'sha384', 'sha512', 'sha3-256', 'sha3-384', 'sha3-512']) {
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
  await run('sha3-384-subtle', () => crypto.subtle.digest('SHA3-384', Buffer.from('abc')));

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
  await run('rsa-oaep-sha3-384', () => {
    const options = { oaepHash: 'sha3-384', oaepLabel: rsaLabel };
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

  await run('sha1-subtle', () => crypto.subtle.digest('SHA-1', Buffer.from('abc')));
  await run('md5-copy', () => crypto.createHash('md5').update('ab').copy().update('c').digest());
  await run('sha1-abc', () => crypto.createHash('sha1').update('abc').digest());
  await run('hmac-md5-rfc2202-2', () => crypto.createHmac('md5', rfc4231Key).update(rfc4231Data).digest());
  await run('sha1-sign-refused', () => crypto.createSign('RSA-SHA1'));
  await run('md5-sign-refused', () => crypto.createSign('RSA-MD5'));
  await run('md5-abc', () => crypto.createHash('md5').update('abc').digest());
  await run('hmac-sha1-rfc2202-2', () => crypto.createHmac('sha1', rfc4231Key).update(rfc4231Data).digest());
  await run('pbkdf2-sha1-rfc6070-1', () => crypto.pbkdf2Sync('password', 'salt', 1, 20, 'sha1'));
  await run('pbkdf2-sha1-rfc6070-2', () => crypto.pbkdf2Sync('password', 'salt', 2, 20, 'sha1'));
  await run('hkdf-sha1-rfc5869-4',
            () => crypto.hkdfSync('sha1', Buffer.alloc(11, 0x0b), hkdfSalt, hkdfInfo, 42));

  await run('retired-prime-sync', () => crypto.generatePrimeSync(16));
  await run('retired-prime-async', () => crypto.generatePrime(16, () => {}));
  await run('retired-pkcs12', () => crypto.parsePKCS12(Buffer.alloc(0)));
  await run('retired-key-store', () => crypto.createPrivateKey(pathToFileURL(path.join(fixtures, 'test-key.pem'))));
  await run('retired-engine', () => crypto.setEngine('dynamic'));
  await run('retired-secure-heap', () => crypto.secureHeapUsed());
  await run('fips-get-off', () => Buffer.from([crypto.getFips()]));
  await run('fips-set-off', () => { crypto.setFips(0); return Buffer.from([crypto.getFips()]); });
  await run('fips-property-get-off', () => Buffer.from([crypto.fips]));
  await run('fips-property-set-off', () => { crypto.fips = 0; return Buffer.from([crypto.getFips()]); });
  await run('retired-fips-enable', () => crypto.setFips(1));
  await run('retired-fips-property-enable', () => { crypto.fips = 1; });
  for (const name of ['verifySpkac', 'exportPublicKey', 'exportChallenge']) {
    await run(`retired-spkac-static-${name}`, () => crypto.Certificate[name](Buffer.from('invalid')));
    await run(`retired-spkac-instance-${name}`, () => new crypto.Certificate()[name](Buffer.from('invalid')));
  }
  for (const [name, option] of [
    ['openssl-config', '--openssl-config='],
    ['openssl-shared-config', '--openssl-shared-config'],
    ['openssl-legacy-provider', '--openssl-legacy-provider'],
    ['enable-fips', '--enable-fips'],
    ['force-fips', '--force-fips=provider'],
    ['secure-heap', '--secure-heap=0'],
    ['secure-heap-min', '--secure-heap-min=2'],
    ['normalized', '--openssl_legacy_provider'],
    ['negated', '--no-enable-fips'],
  ]) {
    for (const source of ['argv', 'env']) {
      await run(`retired-option-${name}-${source}`, () => {
        const child = spawnSync(process.execPath, source === 'argv' ? [option, '-e', ''] : ['-e', ''], {
          encoding: 'utf8', timeout: 10000,
          env: { ...process.env, OPENSSL_CONF: '', NODE_OPTIONS: source === 'env' ? option : '' },
        });
        if (child.status !== 0 && child.stderr.includes('is not supported by this Node.js build')) {
          throw Object.assign(new Error(child.stderr), { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' });
        }
        return Buffer.alloc(0);
      });
    }
  }
  await run('openssl-config-env-ignored', () => {
    const config = path.resolve('retired-openssl.cnf');
    fs.writeFileSync(config, '[\n');
    const child = spawnSync(process.execPath, ['-e', ''], {
      encoding: 'utf8', timeout: 10000, env: { ...process.env, NODE_OPTIONS: '', OPENSSL_CONF: config },
    });
    fs.unlinkSync(config);
    if (child.status !== 0) throw Object.assign(new Error(child.stderr), { code: 'OPENSSL_CONFIG_LOADED' });
    return Buffer.from('ok');
  });
  for (const source of ['argv', 'env']) {
    await run(`fips-indicator-events-option-accepted-${source}`, () => {
      const option = '--enable-fips-indicator-events';
      const child = spawnSync(process.execPath, source === 'argv' ? [option, '-e', ''] : ['-e', ''], {
        encoding: 'utf8', timeout: 10000,
        env: { ...process.env, OPENSSL_CONF: '', NODE_OPTIONS: source === 'env' ? option : '' },
      });
      if (child.status !== 0) throw Object.assign(new Error(child.stderr), { code: 'FIPS_INDICATOR_OPTION_REJECTED' });
      return Buffer.from('ok');
    });
  }
  await run('openssl-ca-option-accepted', () => {
    const child = spawnSync(process.execPath, ['--use-openssl-ca', '-e', ''], {
      encoding: 'utf8', timeout: 10000, env: { ...process.env, NODE_OPTIONS: '', OPENSSL_CONF: '' },
    });
    if (child.status !== 0) throw Object.assign(new Error(child.stderr), { code: 'OPENSSL_CA_REJECTED' });
    return Buffer.from('ok');
  });
  await run('retired-options-hidden', () => {
    const options = ['--openssl-config', '--openssl-shared-config', '--openssl-legacy-provider', '--enable-fips',
      '--force-fips', '--secure-heap', '--secure-heap-min'];
    const help = spawnSync(process.execPath, ['--help'], {
      encoding: 'utf8', timeout: 10000, env: { ...process.env, NODE_OPTIONS: '' },
    });
    const listed = new Set(help.stdout.match(/--[\w-]+/g));
    if (help.status !== 0 || options.some((option) => process.allowedNodeEnvironmentFlags.has(option) ||
                                                     listed.has(option))) {
      throw Object.assign(new Error('retired option is listed'), { code: 'RETIRED_OPTION_LISTED' });
    }
    return Buffer.from('ok');
  });
  for (const name of ['KMAC128', 'kmac-128', 'KMAC256', 'kmac-256',
                      '2.16.840.1.101.3.4.2.19', '2.16.840.1.101.3.4.2.20']) {
    await run(`retired-mac-${name}`, () => crypto.createMac(name, Buffer.alloc(16)));
  }
  for (const name of ['KMAC128', 'KMAC256']) {
    await run(`retired-webcrypto-${name}`, () =>
      crypto.subtle.generateKey({ name, length: 128 }, false, ['sign']));
  }
  for (const name of ['TurboSHAKE128', 'TurboSHAKE256', 'KT128', 'KT256']) {
    await run(`retired-webcrypto-${name}`, () => crypto.subtle.digest({ name, outputLength: 256 }, Buffer.from('abc')));
  }
  await run('retired-macs-hidden', () => {
    if (crypto.getMacs().some((name) => name.startsWith('kmac')) ||
        SubtleCrypto.supports('digest', { name: 'TurboSHAKE128', outputLength: 256 }) ||
        SubtleCrypto.supports('generateKey', { name: 'KMAC128', length: 128 })) {
      throw Object.assign(new Error('KMAC is listed'), { code: 'RETIRED_MAC_LISTED' });
    }
    return Buffer.from('ok');
  });
  const rsaPublicKey = fs.readFileSync(path.join(fixtures, 'test-cert.pem'));
  const rsaPrivateKey = fs.readFileSync(path.join(fixtures, 'test-key.pem'));
  const rsaV15Ciphertext = hex(fs.readFileSync(path.join(fixtures, 'crypto', 'rsa-v15-ciphertext.hex'), 'utf8'));
  await run('retired-rsa-v15-encrypt', () =>
    crypto.publicEncrypt({ key: rsaPublicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from('retire-v15')));
  await run('retired-rsa-v15-decrypt', () =>
    crypto.privateDecrypt({ key: rsaPrivateKey, padding: crypto.constants.RSA_PKCS1_PADDING }, rsaV15Ciphertext));
  await run('rsa-oaep-roundtrip', () => {
    const ciphertext = crypto.publicEncrypt(rsaPublicKey, Buffer.from('ok'));
    return crypto.privateDecrypt(rsaPrivateKey, ciphertext);
  });
  for (const [name, options] of [
    ['dh', { group: 'modp14' }], ['dsa', { modulusLength: 1024 }],
    ['ed448', {}], ['x448', {}], ['ml-dsa-44', {}], ['ml-dsa-65', {}], ['ml-dsa-87', {}],
    ['ml-kem-512', {}], ['ml-kem-1024', {}], ['ec', { namedCurve: 'secp256k1' }],
  ]) {
    await run(`retired-keygen-${name}`, () => crypto.generateKeyPairSync(name, options));
    await run(`retired-keygen-async-${name}`, () => crypto.generateKeyPair(name, options, () => {}));
  }
  await run('retired-dh-create', () => crypto.createDiffieHellman(512));
  await run('retired-dh-constructor', () => new crypto.DiffieHellman(512));
  await run('retired-dh-group', () => crypto.createDiffieHellmanGroup('modp14'));
  await run('retired-dh-get', () => crypto.getDiffieHellman('modp14'));
  await run('retired-dh-group-constructor', () => new crypto.DiffieHellmanGroup('modp14'));
  await run('retired-secp256k1-ecdh', () => crypto.createECDH('secp256k1'));
  await run('retired-secp256k1-convert', () => crypto.ECDH.convertKey(Buffer.from([4]), 'secp256k1'));
  await run('retired-secp256k1-convert-empty', () => crypto.ECDH.convertKey(Buffer.alloc(0), 'secp256k1'));
  for (const curve of ['X448', 'ED448']) {
    await run(`retired-ec-key-alias-${curve}`,
              () => crypto.generateKeyPairSync('ec', { namedCurve: curve }));
  }
  for (const curve of ['SM2', 'sm2', 'SECP256K1', '1.3.132.0.10', '1.2.156.10197.1.301']) {
    await run(`retired-ec-curve-${curve}`, () => crypto.generateKeyPairSync('ec', { namedCurve: curve }));
  }
  await run('retired-sm2-ecdh', () => crypto.createECDH('SM2'));
  await run('retired-sm2-convert', () => crypto.ECDH.convertKey(Buffer.alloc(0), 'SM2'));
  await run('retired-sm2-gost-hidden', () => {
    if (crypto.getCurves().some((name) => /sm2|gost/i.test(name)) ||
        crypto.getHashes().some((name) => /gost/i.test(name))) {
      throw Object.assign(new Error('retired algorithm is listed'), { code: 'RETIRED_ALGORITHM_LISTED' });
    }
    return Buffer.from('ok');
  });
  await run('retired-gost-keygen', () => crypto.generateKeyPairSync('gost2012_256'));
  await run('retired-gost-hash', () => crypto.createHash('md_gost12_256'));
  await run('retired-secp256k1-hidden', () => {
    if (crypto.getCurves().includes('secp256k1')) {
      throw Object.assign(new Error('secp256k1 is listed'), { code: 'RETIRED_CURVE_LISTED' });
    }
    return Buffer.from('ok');
  });
  for (const namedCurve of ['prime256v1', 'secp384r1']) {
    await run(`explicit-curve-import-${namedCurve}`, () => {
      const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve, paramEncoding: 'explicit' });
      const pem = privateKey.export({ format: 'pem', type: 'pkcs8' });
      const imported = crypto.createPrivateKey(pem);
      if (imported.asymmetricKeyDetails.namedCurve !== namedCurve) throw new Error('incorrect curve');
      return Buffer.from('ok');
    });
  }
  await run('x25519-keygen-available', () => {
    const pair = crypto.generateKeyPairSync('x25519');
    return Buffer.from(pair.privateKey.asymmetricKeyType === 'x25519' ? 'ok' : 'bad');
  });
  for (const [name, usages] of [
    ['Ed448', ['sign']], ['X448', ['deriveBits']], ['ML-DSA-44', ['sign']], ['ML-DSA-65', ['sign']],
    ['ML-DSA-87', ['sign']], ['ML-KEM-512', ['encapsulateBits', 'decapsulateBits']],
    ['ML-KEM-1024', ['encapsulateBits', 'decapsulateBits']],
    ['MLKEM1024-P384', ['encapsulateBits', 'decapsulateBits']],
  ]) {
    await run(`retired-web-keygen-${name}`, () => crypto.subtle.generateKey(name, false, usages));
  }
  const retiredKeys = path.join(fixtures, 'crypto', 'retired-keys');
  for (const name of ['dh', 'dsa', 'ed448', 'x448', 'ec', 'ec-explicit', 'sm2',
                      'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87', 'ml-kem-512', 'ml-kem-1024']) {
    const privateKey = fs.readFileSync(path.join(retiredKeys, `${name}-private.pem`));
    const publicKey = fs.readFileSync(path.join(retiredKeys, `${name}-public.pem`));
    await run(`retired-import-private-${name}`, () => crypto.createPrivateKey(privateKey));
    await run(`retired-import-public-${name}`, () => crypto.createPublicKey(publicKey));
    await run(`retired-import-public-from-private-${name}`, () => crypto.createPublicKey(privateKey));
  }
  for (const name of ['ec', 'x448', 'ed448']) {
    const options = name === 'ec' ? { namedCurve: 'secp256k1' } : {};
    for (const part of ['private', 'public']) {
      const key = hex(fs.readFileSync(path.join(retiredKeys, `${name}-${part}.hex`), 'utf8'));
      await run(`retired-import-raw-${part}-${name}`, () =>
        crypto[part === 'private' ? 'createPrivateKey' : 'createPublicKey']({
          key, format: `raw-${part}`, asymmetricKeyType: name, ...options,
        }));
    }
  }
  for (const name of ['x448', 'ed448']) {
    const x = hex(fs.readFileSync(path.join(retiredKeys, `${name}-public.hex`), 'utf8')).toString('base64url');
    const d = hex(fs.readFileSync(path.join(retiredKeys, `${name}-private.hex`), 'utf8')).toString('base64url');
    const jwk = { kty: 'OKP', crv: name === 'x448' ? 'X448' : 'Ed448', x, d };
    await run(`retired-import-jwk-private-${name}`, () => crypto.createPrivateKey({ key: jwk, format: 'jwk' }));
    await run(`retired-import-jwk-public-${name}`,
              () => crypto.createPublicKey({ key: { kty: jwk.kty, crv: jwk.crv, x }, format: 'jwk' }));
  }
  await run('retired-dsa-sign-pem', () => crypto.sign('sha256', Buffer.from('abc'),
    fs.readFileSync(path.join(retiredKeys, 'dsa-private.pem'))));
  await run('retired-x448-derive-pem', () => crypto.diffieHellman({
    privateKey: fs.readFileSync(path.join(retiredKeys, 'x448-private.pem')),
    publicKey: fs.readFileSync(path.join(retiredKeys, 'x448-public.pem')),
  }));
  await run('retired-x509-public-key', () =>
    new crypto.X509Certificate(fs.readFileSync(path.join(retiredKeys, 'ec-certificate.pem'))).publicKey);

  await run('sha224-refused', () => crypto.createHash('sha224').update('abc').digest());
  await run('shake256-refused', () => crypto.createHash('shake256').update('abc').digest());
  await run('sha512-256-oneshot-refused', () => crypto.hash('sha512-256', 'abc', 'buffer'));
  for (const name of ['sha3-256', 'sha3-384', 'sha3-512']) {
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
