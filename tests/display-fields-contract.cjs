'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');

const fields = [
  'era', 'year', 'quarter', 'month', 'weekOfYear', 'weekday', 'day',
  'dayPeriod', 'hour', 'minute', 'second', 'timeZoneName',
];
const inventory = process.argv[2];
const locales = inventory ? fs.readFileSync(inventory, 'utf8').trim().split('\n') : ['en', 'en-US'];
const rows = locales.map(locale => ['long', 'short', 'narrow'].map(style => {
  const display = new Intl.DisplayNames(locale, { type: 'dateTimeField', style, fallback: 'none' });
  assert.throws(() => display.of(''), RangeError);
  assert.throws(() => display.of('weekdayOfMonth'), RangeError);
  assert.throws(() => display.of({ toString() { return 'timezoneName'; } }), RangeError);
  assert.equal(display.of({ toString() { return 'timeZoneName'; } }), display.of('timeZoneName'));
  const resolved = display.resolvedOptions();
  if (!inventory) {
    assert.ok(['en', 'en-US'].includes(resolved.locale));
    delete resolved.locale;
  }
  return [resolved, fields.map(field => display.of(field))];
}));
console.log(JSON.stringify(rows));
