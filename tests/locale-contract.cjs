'use strict';

const assert = require('node:assert/strict');

for (const [input, canonical] of [
  ['IW-il', 'he-IL'],
  ['sh-RS', 'sr-Latn-RS'],
  ['en-SU', 'en-RU'],
  ['ja-Latn-hepburn-heploc', 'ja-Latn-alalc97'],
  ['en-US-posix', 'en-US-u-va-posix'],
  ['en-u-ca-islamicc', 'en-u-ca-islamic-civil'],
  ['en-u-kf-yes', 'en-u-kf'],
  ['en-u-tz-usnavajo', 'en-u-tz-usden'],
  ['en-u-sd-cn11', 'en-u-sd-cnbj'],
  ['en-t-iw-il-h0-hybrid', 'en-t-he-il-h0-hybrid'],
  ['en-t-en-us-m0-names', 'en-t-en-us-m0-prprname'],
  ['en-u-ca-foo-ca-bar', 'en-u-ca-foo'],
  ['en-u-foo-foo', 'en-u-foo'],
]) {
  assert.deepEqual(Intl.getCanonicalLocales([input, canonical]), [canonical], input);
}

for (const tag of ['zh-cmn', 'en_US', 'en-US-', 'en-abcdef-abcdef',
  'en-abcdef-ABCDEF', 'en-t-de-abcdef-ABCDEF', 'en-a-foo-a-bar']) {
  assert.throws(() => Intl.getCanonicalLocales(tag), RangeError, tag);
}
for (const [input, max, min] of [
  ['und', 'en-Latn-US', 'en'],
  ['und-419', 'es-Latn-419', 'es-419'],
  ['und-Abcd-XY', 'en-Abcd-XY', 'en-Abcd-XY'],
  ['zh-Hant-TW', 'zh-Hant-TW', 'zh-TW'],
  ['en-Latn-ZZ', 'en-Latn-ZZ', 'en'],
  ['zz-Zzzz-ZZ', 'zz-Zzzz-ZZ', 'zz-Zzzz-ZZ'],
  ['sl-rozaj', 'sl-Latn-SI-rozaj', 'sl-rozaj'],
  ['en-US-posix', 'en-Latn-US-u-va-posix', 'en-u-va-posix'],
  ['en-a-foo-t-en-us-h0-hybrid-u-kn-x-foo',
    'en-Latn-US-a-foo-t-en-us-h0-hybrid-u-kn-x-foo',
    'en-a-foo-t-en-us-h0-hybrid-u-kn-x-foo'],
]) {
  const locale = new Intl.Locale(input);
  assert.equal(locale.maximize().toString(), max, input);
  assert.equal(locale.minimize().toString(), min, input);
}
console.log('Locale canonicalization contract passed');
