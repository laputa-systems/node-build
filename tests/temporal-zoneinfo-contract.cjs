'use strict';

const zones = ['UTC', 'America/New_York', 'Asia/Kathmandu', 'Australia/Lord_Howe'];
const instants = ['1969-07-20T20:17Z', '2026-03-08T07:00Z', '2026-11-01T06:00Z'];
console.log(JSON.stringify(zones.map(zone => instants.map(time =>
  Temporal.Instant.from(time).toZonedDateTimeISO(zone).toString()))));
