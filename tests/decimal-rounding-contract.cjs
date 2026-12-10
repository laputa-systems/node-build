'use strict';

const modes = ['ceil', 'floor', 'expand', 'trunc', 'halfCeil', 'halfFloor',
  'halfExpand', 'halfTrunc', 'halfEven'];
const increments = [1, 2, 5, 10, 20, 25, 50, 100, 200, 250, 500, 1000,
  2000, 2500, 5000];
const numbers = modes.map(roundingMode => increments.map(roundingIncrement => {
  const formatter = new Intl.NumberFormat('en', {
    minimumFractionDigits: 3, maximumFractionDigits: 3, roundingIncrement, roundingMode,
  });
  const half = roundingIncrement / 2000;
  return [half, -half, half * 3, -half * 3, half - 1e-9, half + 1e-9,
    -0, 0, 25.125, -999.999, 1e-200, 1e21, '999999999999999999999.9995',
    9007199254740993n, NaN, Infinity, -Infinity].map(value => formatter.format(value));
}));

const notation = ['standard', 'scientific', 'engineering', 'compact'].map(notation =>
  ['auto', 'morePrecision', 'lessPrecision'].map(roundingPriority => {
    const options = {
      notation, roundingPriority, minimumFractionDigits: 2, maximumFractionDigits: 2,
      minimumSignificantDigits: 2, maximumSignificantDigits: 3, roundingMode: 'halfEven',
      trailingZeroDisplay: 'stripIfInteger',
    };
    const formatter = new Intl.NumberFormat('en', options);
    const plurals = new Intl.PluralRules('en', options);
    return [-0, -0.000009995, 0.00009995, 0.9995, 0.9999999999999999,
      1, 1.0000000000000002, 9.995, 99.95, 999.5, 9995, 999500, 1e-100].map(value =>
      [formatter.format(value), formatter.format(String(value)), plurals.select(value),
        formatter.formatRangeToParts(value, value * 1.01), plurals.selectRange(value, value * 1.01)]);
  }));

const relative = ['en', 'en-US-posix'].map(locale => {
  const formatter = new Intl.RelativeTimeFormat(locale);
  return [-0, 0.0005, 0.0015, -0.0025, 0.0000015, 0.9995, -1.0005, 1e-100,
    100000000000000.5].map(value => formatter.formatToParts(value, 'day'));
});

const durations = [0, 1, 2, 3, 6, 9].map(fractionalDigits => {
  const formatter = new Intl.DurationFormat('en', { style: 'digital', fractionalDigits });
  return [1, -1].map(sign => formatter.formatToParts({
    hours: sign, minutes: sign * 59, seconds: sign * 59,
    milliseconds: sign * 999, microseconds: sign * 599, nanoseconds: sign * 501,
  }));
});

console.log(JSON.stringify({ numbers, notation, relative, durations }));
