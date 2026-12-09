'use strict';

const { createHash } = require('node:crypto');
const forms = [undefined, 'NFC', 'NFD', 'NFKC', 'NFKD'];
const inputs = [
  '', 'ASCII', 'éÅ', 'e\u0301', '\u212b\u2126\u212a',
  'a\u0315\u0300\u05ae', 'ﬃ①Ａｶﾞ', '\u00a0\u00bc\u3300',
  '\u1100\u1161\u11a8각', '\u{1d15e}\u{1d400}', '\u{16d68}\u{16d67}',
  '\ud800', '\udc00', '\ud800\ud800\udc00\udc00',
  'e\u0301\ud800\u0301\udc00\u212b', '\ufb03'.repeat(300) + '\ud800',
];
const cases = inputs.map(input => forms.map(form => {
  const normalized = input.normalize(form);
  return normalized.length > 50
    ? createHash('sha256').update(normalized, 'utf16le').digest('hex')
    : normalized;
}));
const errors = [];
const capture = fn => {
  try { return fn(); } catch (e) { return e.name; }
};
errors.push(capture(() => ''.normalize('nfc')));
errors.push(capture(() => ''.normalize(null)));
errors.push(capture(() => ''.normalize(Symbol())));
errors.push(capture(() => String.prototype.normalize.call(null)));
const coercion = [];
const normal = String.prototype.normalize.call(
  { toString() { coercion.push('receiver'); return 'é'; } },
  { toString() { coercion.push('form'); return 'NFD'; } },
);
console.log(JSON.stringify({ cases, errors, coercion, normal }));
