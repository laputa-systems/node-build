'use strict';

const { createHash } = require('node:crypto');

const locales = ['en', 'en-GB', 'en-US-posix', 'fr', 'de', 'es-419', 'hi',
  'ar', 'fa', 'ja', 'zh-Hant', 'bn', 'en-u-nu-arab', 'en-u-nu-hanidec',
  'en-u-nu-fullwide', 'en-u-nu-foobar'];
const styles = [
  {},
  { style: 'percent' },
  ...['symbol', 'narrowSymbol', 'code', 'name'].map(currencyDisplay =>
    ({ style: 'currency', currency: 'USD', currencyDisplay, currencySign: 'accounting' })),
  { style: 'currency', currency: 'JPY' },
  { style: 'currency', currency: 'ZZZ', currencyDisplay: 'name' },
  ...['long', 'short', 'narrow'].map(unitDisplay =>
    ({ style: 'unit', unit: 'kilometer-per-hour', unitDisplay })),
  { style: 'unit', unit: 'day', unitDisplay: 'long' },
];
const presentation = [
  { notation: 'standard' },
  { notation: 'scientific', maximumSignificantDigits: 3 },
  { notation: 'engineering', minimumIntegerDigits: 2 },
  { notation: 'compact', compactDisplay: 'short' },
  { notation: 'compact', compactDisplay: 'long' },
  ...[false, 'auto', 'always', 'min2'].map(useGrouping =>
    ({ useGrouping, minimumIntegerDigits: 5 })),
  ...['auto', 'always', 'min2'].map(useGrouping => ({
    notation: 'compact', compactDisplay: 'short', useGrouping,
    minimumIntegerDigits: 4, minimumSignificantDigits: 2, maximumSignificantDigits: 2,
  })),
  ...['auto', 'always', 'exceptZero', 'negative', 'never'].map(signDisplay =>
    ({ signDisplay, maximumFractionDigits: 1 })),
  { numberingSystem: 'arabext', minimumFractionDigits: 2 },
];
const values = [
  NaN, -Infinity, Infinity, -0, 0, -0.004, 0.004, -1, 1, 2,
  -1.005, 1.005, 1e-9, 1000, 12345.6789, 999500, 1e21,
  9007199254740993n, '9007199254740993.0123', '-0e-5',
];
const pairs = [
  [1, 1], [1.0001, 1.0002], [-0.001, -0.002], [-0, 0], [-1, 2],
  [1234.56, 999500], [2, 1], [-Infinity, 1], [1, Infinity],
  ['9007199254740993.1', 9007199254740994n], [NaN, 1], [1, NaN],
  ['+1', 1], ['1.0', 1], ['1e0', 1], ['+0', 0], ['-0', 0], ['-0.01', 0],
];

function capture(fn) {
  try {
    return fn();
  } catch (error) {
    return { name: error.name, message: error.message };
  }
}

const hashes = Object.fromEntries(locales.map(locale => {
  const hash = createHash('sha256');
  const update = row => hash.update(JSON.stringify(row) + '\n');
  for (const style of styles) {
    for (const options of presentation) {
      update([style, options]);
      const formatter = capture(() => new Intl.NumberFormat(locale, { ...style, ...options }));
      if (!(formatter instanceof Intl.NumberFormat)) {
        update(formatter);
        continue;
      }
      update(formatter.resolvedOptions());
      for (const value of values) {
        update([capture(() => formatter.format(value)),
          capture(() => formatter.formatToParts(value))]);
      }
      for (const [start, end] of pairs) {
        update([capture(() => formatter.formatRange(start, end)),
          capture(() => formatter.formatRangeToParts(start, end))]);
      }
    }
  }
  const boundary = capture(() => new Intl.NumberFormat(locale, {
    notation: 'scientific', maximumSignificantDigits: 4,
  }));
  if (!(boundary instanceof Intl.NumberFormat)) {
    update(boundary);
  } else {
    for (const value of ['1e-32768', '1e-32769']) {
      update(['fixed-decimal-boundary', value,
        capture(() => boundary.format(value)),
        capture(() => boundary.formatToParts(value))]);
    }
    update(['fixed-decimal-boundary-range',
      capture(() => boundary.formatRange('1e-32768', '1e-32769')),
      capture(() => boundary.formatRangeToParts('1e-32768', '1e-32769'))]);
  }
  return [locale, hash.digest('hex')];
}));

console.log(JSON.stringify(hashes, null, 2));
