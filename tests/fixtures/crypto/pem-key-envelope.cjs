'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const tls = path.join(__dirname, '../tls');
const first = fs.readFileSync(path.join(tls, 'rsa-v1-key.pem'), 'utf8');
const second = fs.readFileSync(path.join(tls, 'rsa-v1-other-key.pem'), 'utf8');
const cert = fs.readFileSync(path.join(tls, 'rsa-v1-cert.pem'), 'utf8');
const firstId = crypto.createPublicKey(first).export({ type: 'spki', format: 'der' }).toString('base64');
const secondId = crypto.createPublicKey(second).export({ type: 'spki', format: 'der' }).toString('base64');
const pubFirst = crypto.createPublicKey(first).export({ type: 'spki', format: 'pem' });
const pubSecond = crypto.createPublicKey(second).export({ type: 'pkcs1', format: 'pem' });
const bogus = '-----BEGIN UNRELATED-----\nYWJj\n-----END UNRELATED-----\n';
const traditional = first.replace('\n', '\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00000000000000000000000000000000\n\n');
const inputs = {
  canonical: first,
  prose: `arbitrary prose\n${first}`,
  crlf: first.replace(/\n/g, '\r\n'),
  trailingSpace: first.replace(/\n/g, '  \n'),
  leadingOther: bogus + first,
  firstKey: first + second,
  firstEncrypted: traditional + second,
  afterEncrypted: second + traditional,
  mismatchedEnd: first.replace('END RSA PRIVATE KEY', 'END PRIVATE KEY'),
  invalidBase64: first.replace(/\n([A-Za-z0-9+/])/, '\n!'),
  invalidThenValid: first.replace(/\n([A-Za-z0-9+/])/, '\n!') + second,
  missingPadding: first.replace(/=+\n-----END/, '\n-----END'),
  noncanonicalPaddingBits: first.replace(/([A-Za-z0-9+/])(=+)\n-----END/, (_, last, padding) => {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    return `${alphabet[alphabet.indexOf(last) | 1]}${padding}\n-----END`;
  }),
  noFinalNewline: first.trimEnd(),
  softEof: first.replace('-----END RSA PRIVATE KEY-----', '-\n-----END RSA PRIVATE KEY-----'),
  blankPrefix: `\n\n${first}`,
  utf8Bom: `\ufeff${first}`,
  internalSpace: first.replace(/\n([A-Za-z0-9+/]{20})/, '\n$1 '),
  wrappedShort: first.replace(/([A-Za-z0-9+/]{32})([A-Za-z0-9+/]{32})/g, '$1\n$2'),
  blankAfterBegin: first.replace('-----BEGIN RSA PRIVATE KEY-----\n', '-----BEGIN RSA PRIVATE KEY-----\n\n'),
  malformedOther: bogus.replace('END UNRELATED', 'END WRONG') + first,
  unknownHeader: first.replace('\n', '\nAnything: value\n\n'),
  noEnd: first.replace('-----END RSA PRIVATE KEY-----', ''),
  formFeed: first.replace(/\n([A-Za-z0-9+/]{20})/, '\n$1\f'),
  internalTab: first.replace(/\n([A-Za-z0-9+/]{20})/, '\n$1\t'),
  internalNull: first.replace(/\n([A-Za-z0-9+/]{20})/, '\n$1\0'),
  extraPadding: first.replace(/=+\n-----END/, '===\n-----END'),
  urlAlphabet: first.replace(/\n([A-Za-z0-9]{2})[+/]/, '\n$1_'),
  trailingAfterEnd: first.replace('-----END RSA PRIVATE KEY-----', '-----END RSA PRIVATE KEY-----garbage'),
  badBegin: first.replace('-----BEGIN RSA PRIVATE KEY-----', '-----BEGIN RSA PRIVATE KEY-----bad'),
  blankAfterBody: first.replace('-----END RSA PRIVATE KEY-----', '\n-----END RSA PRIVATE KEY-----'),
  longLine: first.replace(/\n/g, '').replace('-----BEGIN RSA PRIVATE KEY-----', '-----BEGIN RSA PRIVATE KEY-----\n').replace('-----END RSA PRIVATE KEY-----', '\n-----END RSA PRIVATE KEY-----\n'),
  certThenSpki: cert + pubSecond + pubFirst,
  pkcs1ThenSpki: pubSecond + pubFirst,
  spkiThenPkcs1: pubFirst + pubSecond,
};
for (const [name, value] of Object.entries(inputs)) {
  try {
    const key = name.includes('Spki') || name.includes('Pkcs1') ? crypto.createPublicKey(value) : crypto.createPrivateKey(value);
    const id = (key.type === 'public' ? key : crypto.createPublicKey(key)).export({ type: 'spki', format: 'der' }).toString('base64');
    console.log(`${name}:${id === firstId ? 'first' : id === secondId ? 'second' : 'other'}`);
  } catch { console.log(`${name}:error`); }
}

const begin = first.indexOf('\n') + 1;
const end = first.indexOf('-----END');
const body = first.slice(begin, end);
const mutations = ['\t', ' ', '\r', '\n', '\v', '\f', '!', '=', '-', '_', '\0'];
const points = [0, 1, 2, 3, 62, 63, 64, 65, body.length - 3, body.length - 2, body.length - 1];
for (const point of points) for (const [index, mutation] of mutations.entries()) {
  const value = first.slice(0, begin) + body.slice(0, point) + mutation + body.slice(point) + first.slice(end);
  try { crypto.createPrivateKey(value); console.log(`mutation-${point}-${index}:ok`); }
  catch { console.log(`mutation-${point}-${index}:error`); }
}
