'use strict';

const assert = require('node:assert/strict');

const configurations = [
  ...['long', 'short', 'narrow', 'digital'].map(style => ['en', { style }]),
  ...[0, 1, 3, 9].map(fractionalDigits => ['en', { style: 'digital', fractionalDigits }]),
  ['en', { hoursDisplay: 'always', minutesDisplay: 'always' }],
  ['en-GB', { style: 'short' }],
  ['en-US-posix', { style: 'long' }],
  ['en-u-nu-hanidec', { style: 'digital' }],
  ['ar', { style: 'long' }],
  ['ar-u-nu-latn', { style: 'digital' }],
  ['fi', { style: 'digital' }],
  ['fr', { style: 'short' }],
  ['ja', { style: 'narrow' }],
  ['zh-Hant', { style: 'long' }],
];
const durations = [
  { years: 0 },
  { minutes: 1 },
  { hours: 1, minutes: 2 },
  { years: 1, months: 2, weeks: 3, days: 4, hours: 5, minutes: 6, seconds: 7 },
  { hours: -4, seconds: -1, milliseconds: -234, microseconds: -567, nanoseconds: -890 },
  { hours: 104, minutes: 120, seconds: 240, milliseconds: 1357 },
  { milliseconds: 4, microseconds: 2, nanoseconds: 7 },
];
const rows = configurations.map(([locale, options]) => {
  const formatter = new Intl.DurationFormat(locale, options);
  return [formatter.resolvedOptions(), durations.map(duration =>
    [formatter.format(duration), formatter.formatToParts(duration)])];
});
const formatter = new Intl.DurationFormat('en', { style: 'digital', fractionalDigits: 3 });
if (typeof Temporal !== 'undefined') {
  const duration = { hours: -1, milliseconds: -235 };
  assert.equal(Temporal.Duration.from(duration).toLocaleString('en', {
    style: 'digital', fractionalDigits: 3,
  }), formatter.format(duration));
  assert.equal(formatter.format('PT1H'), formatter.format({ hours: 1 }));
} else {
  assert.throws(() => formatter.format('PT1H'), RangeError);
}
function error(call) {
  try { call(); } catch (e) { return e.name; }
  return null;
}
const errors = [
  error(() => formatter.format({})),
  error(() => formatter.formatToParts({ hours: 1, minutes: -1 })),
  error(() => formatter.format({ seconds: 1.5 })),
  error(() => new Intl.DurationFormat('en', { fractionalDigits: 10 })),
];
console.log(JSON.stringify({ rows, errors }));
