'use strict';

const crypto = require('node:crypto');
const { once } = require('node:events');
const names = [
  ['sha1', 'SHA-1', 'ssl3-sha1', '1.3.14.3.2.26'],
  ['md5', 'ssl3-md5', '1.2.840.113549.2.5'],
  ['sha256', 'SHA-256', 'SHA2-256', '2.16.840.1.101.3.4.2.1'],
  ['sha384', 'SHA-384', 'SHA2-384', '2.16.840.1.101.3.4.2.2'],
  ['sha512', 'SHA-512', 'SHA2-512', '2.16.840.1.101.3.4.2.3'],
];

function capture(fn) {
  try { return { value: fn() }; } catch (error) {
    return { code: error.code, message: error.message };
  }
}

async function main() {
  const result = [['mac-catalog', crypto.getMacs().includes('hmac')]];
  for (const aliases of names) {
    for (const digest of aliases) {
      for (const key of [Buffer.alloc(0), Buffer.from('hello'),
                         crypto.createSecretKey(Buffer.from('hello'))]) {
        const mac = crypto.createMac('hMaC', key, { digest });
        mac.update('a').update(Buffer.alloc(0)).update('bc');
        result.push([digest, mac.final('hex')]);
        result.push(capture(() => mac.update('x')));
        result.push(capture(() => mac.final()));
      }
    }
  }
  for (const options of [
    {}, { digest: 'RSA-SHA256' }, { digest: 'unknown' }, { digest: 'sha3-256' },
    { digest: 'sha256', cipher: 'aes-128-cbc', iv: Buffer.alloc(0) },
    { digest: 'sha256', iv: Buffer.alloc(0) },
    { digest: 'sha256', customization: Buffer.alloc(0) },
    { digest: 'sha256', salt: Buffer.alloc(0) },
    { digest: 'sha256', outputLength: 1 },
    { digest: 'sha256', outputLength: 4294967295 },
    { digest: null }, { digest: 'sha256', iv: 'bad' },
  ]) {
    result.push(capture(() => crypto.createMac('hmac', Buffer.alloc(0), options).final('hex')));
  }
  const storage = Uint8Array.from([0xff, 1, 2, 3, 0xff]);
  const keyView = new DataView(storage.buffer, 1, 3);
  result.push(['view', crypto.createMac('hmac', keyView, { digest: 'sha256' })
    .update(new Uint8Array(storage.buffer, 1, 3)).final('hex')]);
  result.push(['cmac', crypto.createMac('cmac', Buffer.alloc(16), { cipher: 'aes-128-cbc' })
    .update('abc').final('hex')]);
  result.push(capture(() => crypto.createMac('hmac', 'bad-key', { digest: 'sha256', iv: 'bad' })));
  result.push(capture(() => crypto.createMac('unknown', Buffer.alloc(0), { digest: 'sha256' })));
  result.push(capture(() => crypto.createMac('hmac', 'bad-key', { digest: 'sha256' })));
  const mac = crypto.createMac('hmac', Buffer.from('key'), { digest: 'sha256' });
  const chunks = [];
  mac.on('data', chunk => chunks.push(chunk));
  mac.write('a');
  mac.end('bc');
  await once(mac, 'end');
  result.push(['stream', Buffer.concat(chunks).toString('hex')]);
  console.log(JSON.stringify(result));
}

main().catch(error => { console.error(error); process.exitCode = 1; });
