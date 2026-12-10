'use strict';

const locales = [
  'ar', 'cy', 'en', 'es', 'fr', 'ga', 'he', 'ja', 'lv', 'pl', 'pt', 'pt-PT',
  'ro', 'ru', 'sl', 'uk', 'zh',
];
const options = [
  {}, { type: 'ordinal' }, { minimumFractionDigits: 2 },
  { minimumFractionDigits: 2, trailingZeroDisplay: 'stripIfInteger' },
  { minimumSignificantDigits: 3, maximumSignificantDigits: 3 },
  { maximumFractionDigits: 0, roundingMode: 'halfEven' },
  { maximumFractionDigits: 0, roundingMode: 'floor' },
  { minimumFractionDigits: 2, maximumFractionDigits: 2, roundingIncrement: 5 },
  { maximumSignificantDigits: 3, maximumFractionDigits: 1, roundingPriority: 'morePrecision' },
  { maximumSignificantDigits: 3, maximumFractionDigits: 1, roundingPriority: 'lessPrecision' },
  { notation: 'compact' }, { notation: 'compact', compactDisplay: 'long' },
  { notation: 'scientific' }, { notation: 'engineering' },
];
const values = [
  -Infinity, -12345.675, -2.5, -1.5, -1, -0, 0, 0.000001, 0.01, 0.995,
  1, 1.01, 1.025, 1.45, 1.5, 1.9995, 2, 2.5, 3, 4, 5, 6, 10, 11, 12, 20,
  21, 22, 23, 99, 100, 101, 999.5, 1000, 1234.5, 1000000,
  9e16 + 16, 1e18, 1e20, 1e21, Number.MAX_VALUE, Infinity, NaN,
];
const ranges = [
  [-Infinity, -1], [-2, -1], [-1, 1], [-0, 0], [0, 1], [1, 1], [1, 2],
  [2, 1], [2, 3], [3, 11], [3, 100], [0.995, 1.025], [1.45, 1.5],
  [1, 1000], [1e6, 1e21], [5, Infinity], [Infinity, Infinity],
  [undefined, 1], [1, undefined], [NaN, 1], [1, NaN],
];
function attempt(operation) {
  try { return operation(); } catch (error) { return error.name; }
}
const results = locales.flatMap(locale => options.map(option => {
  const rules = new Intl.PluralRules(locale, option);
  return [
    rules.resolvedOptions(), values.map(x => attempt(() => rules.select(x))),
    ranges.map(([x, y]) => attempt(() => rules.selectRange(x, y))),
  ];
}));
console.log(JSON.stringify(results));
