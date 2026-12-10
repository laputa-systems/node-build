'use strict';

const { createHash } = require('node:crypto');

const locales = ['en', 'en-GB', 'fr', 'ar', 'hi', 'ja', 'zh-Hant'];
const zones = ['UTC', 'US/Eastern', 'Asia/Kathmandu', 'Australia/Lord_Howe', '+05:45'];
const options = [
  { dateStyle: 'full', timeStyle: 'long' },
  { dateStyle: 'short', timeStyle: 'short', hourCycle: 'h24' },
  { weekday: 'short', era: 'short', year: 'numeric', month: 'long', day: 'numeric' },
  { hour: 'numeric', minute: '2-digit', second: '2-digit', fractionalSecondDigits: 3,
    timeZoneName: 'longOffset', hourCycle: 'h11' },
  { hour: 'numeric', timeZoneName: 'shortGeneric', hour12: true },
  ...['buddhist', 'hebrew', 'islamic-civil', 'japanese', 'iso8601'].map(calendar =>
    ({ calendar, numberingSystem: 'arab', year: 'numeric', month: 'long', day: 'numeric' })),
];
const values = [
  -8640000000000000, Date.parse('1880-01-01Z'), 0,
  Date.parse('2026-03-08T06:59:59.999Z'), Date.parse('2026-03-08T07:00Z'),
  Date.parse('2026-11-01T05:59:59.999Z'), Date.parse('2026-11-01T06:00Z'),
  8640000000000000, NaN,
];

function capture(fn) {
  try {
    return fn();
  } catch ({ name, message }) {
    return { name, message };
  }
}

const hashes = {};
for (const locale of locales) {
  const hash = createHash('sha256');
  const add = row => hash.update(JSON.stringify(row) + '\n');
  for (const timeZone of zones) {
    for (const fields of options) {
      const formatter = new Intl.DateTimeFormat(locale, { ...fields, timeZone });
      add(formatter.resolvedOptions());
      for (const value of values) {
        add([capture(() => formatter.format(value)), capture(() => formatter.formatToParts(value))]);
      }
      for (const [a, b] of [[0, 0], [3, 4], [5, 6], [6, 5], [0, 8]]) {
        add([capture(() => formatter.formatRange(values[a], values[b])),
          capture(() => formatter.formatRangeToParts(values[a], values[b]))]);
      }
      add(capture(() => formatter.format(Temporal.Instant.fromEpochMilliseconds(0))));
      add(capture(() => formatter.format(Temporal.PlainDate.from('2026-03-08'))));
    }
  }
  hashes[locale] = hash.digest('hex');
}

const date = createHash('sha256');
for (const zone of [...zones.slice(0, -1), 'Europe/Dublin', 'Pacific/Apia']) {
  process.env.TZ = zone;
  for (const epoch of values.slice(0, -1)) {
    const value = new Date(epoch);
    date.update(JSON.stringify([zone, value.getTimezoneOffset(), value.toString()]) + '\n');
  }
  for (const components of [[2026, 2, 8, 2, 30], [2026, 10, 1, 1, 30], [2011, 11, 30, 12]]) {
    date.update(new Date(...components).toISOString() + '\n');
  }
  date.update(JSON.stringify([Intl.DateTimeFormat().resolvedOptions().timeZone,
    Temporal.Now.timeZoneId()]) + '\n');
}
hashes.date = date.digest('hex');
console.log(JSON.stringify(hashes, null, 2));
