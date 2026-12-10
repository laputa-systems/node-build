'use strict';

const { createHash } = require('node:crypto');

const locales = [
  'en', 'en-GB', 'ar', 'ar-u-nu-latn', 'es', 'es-MX', 'fr', 'fr-CA',
  'de', 'he', 'ja', 'lv', 'pl', 'pt', 'pt-PT', 'ru', 'sl', 'uk', 'zh',
  'zh-Hant', 'hi', 'bn', 'fa', 'sw', 'cy', 'th', 'en-u-nu-hanidec',
  'ars', 'shi-Tfng', 'vai-Vaii', 'fr-CH', 'fr-CH-u-nu-arab', 'en-US-u-va-posix',
  'sd', 'sd-u-nu-arabext', 'sd-Deva-u-nu-arab',
];
const units = ['second', 'minute', 'hour', 'day', 'week', 'month', 'quarter', 'year'];
const values = [
  -12345.6785, -10000.125, -1000.1, -2.001, -2, -1.999, -1.01,
  -1.005, -1, -0.995, -0.994, -0.5, -0.006, -0.005, -0.0049, -0.0005,
  -0, 0, 0.0005, 0.0049, 0.005, 0.006, 0.5, 0.994,
  0.995, 1, 1.005, 1.01, 1.999, 2, 2.001, 3, 5, 11,
  999.9996, 1000.1, 10000.125, 12345.6785, 1e21, Number.MAX_VALUE,
];
function attempt(operation) {
  try { return operation(); } catch (error) { return error.name; }
}
const rows = locales.flatMap(locale => ['long', 'short', 'narrow'].flatMap(style =>
  ['always', 'auto'].map(numeric => {
    const formatter = new Intl.RelativeTimeFormat(locale, { style, numeric });
    const outputs = units.map(unit => values.map(value =>
      [formatter.format(value, unit), formatter.formatToParts(value, unit)]));
    return [formatter.resolvedOptions(), outputs.map(output =>
      createHash('sha256').update(JSON.stringify(output)).digest('hex'))];
  })));
const formatter = new Intl.RelativeTimeFormat('en');
const errors = [
  () => formatter.format(Infinity, 'day'),
  () => formatter.formatToParts(-Infinity, 'day'),
  () => formatter.format(NaN, 'day'),
  () => formatter.format(1, 'decade'),
  () => formatter.formatToParts(1n, 'day'),
  () => new Intl.RelativeTimeFormat('en', { numeric: 'invalid' }),
  () => new Intl.RelativeTimeFormat('en', { style: 'invalid' }),
].map(attempt);
console.log(JSON.stringify({ rows, errors }));
