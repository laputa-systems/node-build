'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');

const inventory = process.argv[2];
const requests = inventory
  ? fs.readFileSync(inventory, 'utf8').trim().split('\n')
  : [undefined, 'en-US', 'en-GB', 'en-US-u-ca-hebrew', 'en-US-u-va-posix',
     'fr-CA', 'es-MX', 'zh-TW', 'sr-ME', 'ars', 'iw', 'zz-ZZ', ['zz-ZZ', 'en-GB']];
const region = ['US', 'GB', 'HK', 'MM', 'AN', 'BU', 'SU', 'UK', 'ZZ', '001',
                '419', '999', 'QM', 'us'];
const calendar = ['gregory', 'buddhist', 'chinese', 'ethioaa', 'ethiopic',
                  'islamic-civil', 'iso8601', 'roc', 'core', 'GREGORY', 'abc-123'];
if (inventory) {
  const codes = JSON.parse(fs.readFileSync(process.argv[3], 'utf8'));
  region.push(...codes.region);
  calendar.push(...codes.calendar);
}

let separator = '[\n';
for (const [type, codes] of [['region', region], ['calendar', calendar]]) {
  for (const locales of requests) {
    for (const localeMatcher of ['lookup', 'best fit']) {
      for (const style of ['long', 'short', 'narrow']) {
        for (const fallback of ['code', 'none']) {
          const display = new Intl.DisplayNames(locales, { type, style, fallback, localeMatcher });
          const invalid = type === 'region' ? ['', 'USA', '12', 'éé'] : ['', 'ab', 'gregorian', 'bad_abc'];
          for (const code of invalid) assert.throws(() => display.of(code), RangeError);
          assert.equal(display.of({ toString: () => codes[0] }), display.of(codes[0]));
          process.stdout.write(separator + JSON.stringify([
            display.resolvedOptions(), codes.map(code => display.of(code)),
          ]));
          separator = ',\n';
        }
      }
    }
  }
}
process.stdout.write('\n]\n');
