'use strict';

const assert = require('node:assert/strict');

const transition = Temporal.Instant.from('2026-03-08T07:00Z');
const zone = 'America/New_York';
const before = transition.subtract({ nanoseconds: 1 }).toZonedDateTimeISO(zone);
const after = transition.add({ nanoseconds: 1 }).toZonedDateTimeISO(zone);
assert.equal(before.offset, '-05:00');
assert.equal(after.offset, '-04:00');
assert.equal(before.getTimeZoneTransition('next').epochNanoseconds, transition.epochNanoseconds);
assert.equal(after.getTimeZoneTransition('previous').epochNanoseconds, transition.epochNanoseconds);
assert.equal(transition.toZonedDateTimeISO('UTC').getTimeZoneTransition('next'), null);

const local = Temporal.PlainDateTime.from('2026-11-01T01:30');
assert.equal(local.toZonedDateTime(zone, { disambiguation: 'earlier' }).offset, '-04:00');
assert.equal(local.toZonedDateTime(zone, { disambiguation: 'later' }).offset, '-05:00');
assert.throws(() => local.toZonedDateTime(zone, { disambiguation: 'reject' }), RangeError);

const zones = ['UTC', 'America/New_York', 'Asia/Kathmandu', 'Australia/Lord_Howe'];
const instants = ['1969-07-20T20:17Z', '2026-03-08T07:00Z', '2026-11-01T06:00Z'];
console.log(JSON.stringify(zones.map(zone => instants.map(time =>
  Temporal.Instant.from(time).toZonedDateTimeISO(zone).toString()))));
