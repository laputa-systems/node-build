'use strict';

const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');

const locales = [
  undefined, 'en', 'en-GB', 'en-US-posix', 'de', 'fr-CA', 'es-419', 'ar',
  'zh', 'zh-Hant-TW', 'ja', 'hi-Latn', 'sr-Latn-RS', 'iw', 'ars', 'zz-ZZ',
  ['zz-ZZ', 'en-GB'],
];
const codes = [
  'en', 'en-GB', 'en-US', 'en-US-posix', 'en-US-u-va-posix', 'en-oxendict',
  'en-1901-oxendict', 'de-CH', 'de-CH-1901', 'de-Latn-CH-1901',
  'zh-Hans', 'zh-Hant', 'zh-Hant-TW', 'zh-Hant-HK', 'zh-Zzzz-TW',
  'sr-Latn-RS', 'es-419', 'fr-CA', 'pt-PT', 'en-BU', 'iw', 'sh', 'mo',
  'und', 'und-Latn', 'zz', 'zz-Latn-XZ',
];
const digest = createHash('sha256');
for (const locale of locales) {
  for (const localeMatcher of ['lookup', 'best fit']) {
    for (const style of ['long', 'short', 'narrow']) {
      for (const fallback of ['code', 'none']) {
        for (const languageDisplay of ['dialect', 'standard']) {
          const display = new Intl.DisplayNames(locale, {
            type: 'language', localeMatcher, style, fallback, languageDisplay,
          });
          for (const invalid of ['', 'i-klingon', 'en_US', 'en-u-ca-gregory',
                                 'en-x-private', 'de-1901-1901', 'en\0US']) {
            assert.throws(() => display.of(invalid), RangeError);
          }
          assert.equal(display.of({ toString: () => 'de-CH' }), display.of('de-CH'));
          digest.update(JSON.stringify([display.resolvedOptions(), codes.map(code => display.of(code))]));
        }
      }
    }
  }
}
console.log(JSON.stringify(digest.digest('hex')));
