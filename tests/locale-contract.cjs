'use strict';

const assert = require('node:assert/strict');
const { execFileSync, spawnSync } = require('node:child_process');
const { createHash } = require('node:crypto');

assert.equal(process.versions.icu, undefined);
assert.equal(process.versions.icu4x, '2.3.1');
assert.equal(process.versions.cldr, '48.0.0');
assert.equal(process.versions.tz, '2025c');
assert.equal(process.versions.unicode, '17.0.0');
assert.equal(execFileSync(process.execPath, ['-p', 'typeof Intl.DateTimeFormat'], {
  env: { ...process.env, NODE_ICU_DATA: '/nonexistent/node-icu-data' },
  encoding: 'utf8',
}).trim(), 'function');
const removedOption = spawnSync(process.execPath, ['--icu-data-dir=/nonexistent/node-icu-data'], {
  encoding: 'utf8',
});
assert.notEqual(removedOption.status, 0);
assert.match(removedOption.stderr, /bad option: --icu-data-dir=/);
assert.doesNotMatch(execFileSync(process.execPath, ['--help'], { encoding: 'utf8' }),
                    /NODE_ICU_DATA|--icu-data-dir/);

for (const [variables, expected] of [
  [{ LANG: 'C.UTF-8' }, 'en-US'],
  [{ LANG: 'en_US_POSIX' }, 'en-US'],
  [{ LANG: 'fr_CA.UTF-8' }, 'fr-CA'],
  [{ LC_MESSAGES: 'iw_IL', LANG: 'en_US' }, 'he-IL'],
  [{ LC_ALL: 'de_DE@euro', LC_MESSAGES: 'fr_CA', LANG: 'en_US' }, 'de-DE-x-lvariant-euro'],
  [{ LANG: 'no_NO@nynorsk' }, 'no-NO-x-lvariant-ny'],
  [{ LC_ALL: '', LANG: 'en_US' }, 'und'],
]) {
  const env = { ...process.env };
  for (const name of ['LC_ALL', 'LC_MESSAGES', 'LANG']) delete env[name];
  const actual = execFileSync(process.execPath, ['-p', 'navigator.language'], {
    env: { ...env, ...variables },
    encoding: 'utf8',
  }).trim();
  assert.equal(actual, expected, JSON.stringify(variables));
}

for (const [input, canonical] of [
  ['IW-il', 'he-IL'],
  ['sh-RS', 'sr-Latn-RS'],
  ['en-SU', 'en-RU'],
  ['ja-Latn-hepburn-heploc', 'ja-Latn-alalc97'],
  ['en-US-posix', 'en-US-u-va-posix'],
  ['en-u-ca-islamicc', 'en-u-ca-islamic-civil'],
  ['en-u-kf-yes', 'en-u-kf'],
  ['en-u-tz-usnavajo', 'en-u-tz-usden'],
  ['en-u-sd-cn11', 'en-u-sd-cnbj'],
  ['en-t-iw-il-h0-hybrid', 'en-t-he-il-h0-hybrid'],
  ['en-t-en-us-m0-names', 'en-t-en-us-m0-prprname'],
  ['en-u-ca-foo-ca-bar', 'en-u-ca-foo'],
  ['en-u-foo-foo', 'en-u-foo'],
]) {
  assert.deepEqual(Intl.getCanonicalLocales([input, canonical]), [canonical], input);
}

for (const tag of ['zh-cmn', 'en_US', 'en-US-', 'en-abcdef-abcdef',
  'en-abcdef-ABCDEF', 'en-t-de-abcdef-ABCDEF', 'en-a-foo-a-bar']) {
  assert.throws(() => Intl.getCanonicalLocales(tag), RangeError, tag);
}
for (const [input, max, min] of [
  ['und', 'en-Latn-US', 'en'],
  ['und-419', 'es-Latn-419', 'es-419'],
  ['und-Abcd-XY', 'en-Abcd-XY', 'en-Abcd-XY'],
  ['zh-Hant-TW', 'zh-Hant-TW', 'zh-TW'],
  ['en-Latn-ZZ', 'en-Latn-ZZ', 'en'],
  ['zz-Zzzz-ZZ', 'zz-Zzzz-ZZ', 'zz-Zzzz-ZZ'],
  ['sl-rozaj', 'sl-Latn-SI-rozaj', 'sl-rozaj'],
  ['en-US-posix', 'en-Latn-US-u-va-posix', 'en-u-va-posix'],
  ['en-a-foo-t-en-us-h0-hybrid-u-kn-x-foo',
    'en-Latn-US-a-foo-t-en-us-h0-hybrid-u-kn-x-foo',
    'en-a-foo-t-en-us-h0-hybrid-u-kn-x-foo'],
]) {
  const locale = new Intl.Locale(input);
  assert.equal(locale.maximize().toString(), max, input);
  assert.equal(locale.minimize().toString(), min, input);
}
const bestFit = { localeMatcher: 'best fit' };
const lookup = { localeMatcher: 'lookup' };
const regional = 'en-Latn-GB-u-nu-arab';
assert.equal(new Intl.ListFormat(regional, bestFit).resolvedOptions().locale, 'en-GB');
assert.equal(new Intl.ListFormat(regional, lookup).resolvedOptions().locale, 'en');
assert.equal(new Intl.NumberFormat(regional, bestFit).resolvedOptions().locale,
             'en-u-nu-arab');
assert.equal(new Intl.NumberFormat(regional, lookup).resolvedOptions().locale,
             'en-u-nu-arab');
assert.deepEqual(Intl.NumberFormat.supportedLocalesOf(['und', regional, 'zz'], bestFit),
                 [regional]);
const localeInputs = ['ar', 'en', 'en-GB', 'zh-CN', 'zh-TW', 'yue-CN',
  'ff-SN', 'ff', 'en-u-va-posix'];
assert.deepEqual(Intl.Segmenter.supportedLocalesOf(localeInputs, lookup),
                 ['en', 'en-GB', 'zh-CN', 'zh-TW', 'yue-CN', 'ff-SN', 'en-u-va-posix']);
for (const service of [Intl.NumberFormat, Intl.DateTimeFormat,
  Intl.DisplayNames, Intl.DurationFormat]) {
  assert.deepEqual(service.supportedLocalesOf(localeInputs, lookup),
                   ['en', 'en-GB', 'en-u-va-posix'], service.name);
}
assert.deepEqual(Intl.supportedValuesOf('collation'), ['emoji', 'eor']);
assert.deepEqual(new Intl.Locale('de').getCollations(), ['emoji', 'eor']);
assert.deepEqual(new Intl.Locale('de-u-co-phonebk').getCollations(), ['phonebk']);
const currencies = Intl.supportedValuesOf('currency');
assert.deepEqual(Intl.supportedValuesOf('calendar'), [
  'buddhist', 'chinese', 'coptic', 'dangi', 'ethioaa', 'ethiopic', 'gregory',
  'hebrew', 'indian', 'islamic', 'islamic-civil', 'islamic-rgsa', 'islamic-tbla',
  'islamic-umalqura', 'iso8601', 'japanese', 'persian', 'roc',
]);
for (const [tag, calendars, firstDay, weekend] of [
  ['th', ['buddhist', 'gregory'], 7, [6, 7]],
  ['th-u-rg-uszzzz', ['gregory'], 7, [6, 7]],
  ['en-u-sd-afkab-fw-mon',
    ['persian', 'gregory', 'islamic', 'islamic-civil', 'islamic-tbla'], 1, [4, 5]],
  ['en-US-u-ca-iso8601', ['iso8601'], 1, [6, 7]],
  ['en-US-u-ca-iso8601-fw-tue', ['iso8601'], 2, [6, 7]],
  ['en-Latn-GB-u-ca-foobar', ['foobar'], 1, [6, 7]],
]) {
  const locale = new Intl.Locale(tag);
  assert.deepEqual(locale.getCalendars(), calendars, tag);
  assert.deepEqual(locale.getWeekInfo(), { firstDay, weekend }, tag);
}
assert.equal(new Intl.DateTimeFormat('en', { calendar: 'Islamicc' })
  .resolvedOptions().calendar, 'islamic-civil');
assert.equal(new Intl.DateTimeFormat('en-u-ca-foobar').resolvedOptions().calendar, 'gregory');
for (const [tag, cycle, numbering, direction] of [
  ['en-GB', 'h23', 'latn', 'ltr'],
  ['en-u-rg-gbzzzz', 'h23', 'latn', 'ltr'],
  ['ar', 'h12', 'latn', 'rtl'],
  ['ar-Latn', 'h12', 'latn', 'ltr'],
  ['und-Adlm', 'h23', 'latn', 'rtl'],
  ['en-u-hc-h24-nu-arab', 'h24', 'arab', 'ltr'],
]) {
  const locale = new Intl.Locale(tag);
  assert.deepEqual(locale.getHourCycles(), [cycle], tag);
  assert.deepEqual(locale.getNumberingSystems(), [numbering], tag);
  assert.deepEqual(locale.getTextInfo(), { direction }, tag);
}
const collator = new Intl.Collator('en-u-foo-kf-upper-kn-nu-arab-x-bar');
assert.equal(collator.resolvedOptions().caseFirst, 'upper');
assert.equal(collator.resolvedOptions().numeric, true);
assert.ok(collator.compare('2', '10') < 0);
for (const tag of ['pa-IN', 'sr-BA', 'sr-ME', 'zh-HK']) {
  assert.equal(new Intl.Collator(tag, { localeMatcher: 'lookup' })
    .resolvedOptions().locale, tag);
}
assert.equal(new Intl.Collator('en-US-posix-u-kn').resolvedOptions().locale,
             'en-US-u-kn-va-posix');
assert.equal(new Intl.ListFormat('en-US-u-nu-arab-va-posix').resolvedOptions().locale,
             'en-US-u-va-posix');
assert.equal(new Intl.NumberFormat('en-u-ca-japanese-nu-arab-x-note')
  .resolvedOptions().locale, 'en-u-nu-arab');
assert.equal(new Intl.Locale('en', { calendar: 'Islamicc', numeric: true })
  .toString(), 'en-u-ca-islamic-civil-kn');
assert.throws(() => new Intl.Locale('en', { numberingSystem: 'ab' }), RangeError);
assert.equal(new Intl.Locale('en-Latn-US-a-foo-t-en-US-h0-hybrid-u-foo-ca-gregory-kn-x-u-kn', {
  language: 'IW', script: 'latn', region: 'gb', numeric: false,
  calendar: 'Islamicc', firstDayOfWeek: 7,
}).toString(), 'he-Latn-GB-a-foo-t-en-us-h0-hybrid-u-foo-ca-islamic-civil-fw-sun-kn-false-x-u-kn');
assert.throws(() => new Intl.Locale('en', { script: '' }), RangeError);
assert.throws(() => new Intl.Locale('en', { calendar: '' }), RangeError);
const localeWithExtensions = new Intl.Locale('sl-Latn-SI-rozaj-biske-u-kn-kf-x-u-ca-gregory');
assert.equal(localeWithExtensions.baseName, 'sl-Latn-SI-biske-rozaj');
assert.equal(localeWithExtensions.language, 'sl');
assert.equal(localeWithExtensions.script, 'Latn');
assert.equal(localeWithExtensions.region, 'SI');
assert.equal(localeWithExtensions.numeric, true);
assert.equal(localeWithExtensions.caseFirst, '');
assert.equal(localeWithExtensions.calendar, undefined);
assert.equal(new Intl.Locale('en-US-posix-u-kn').baseName, 'en-US-u-va-posix');
assert.deepEqual(new Intl.Locale('en-u-co-emoji').getCollations(), ['emoji']);
assert.equal(new Intl.Locale('en-u-kn-x-lvariant-posix').toString(),
             'en-u-kn-x-lvariant-posix');
const timeZoneHash = createHash('sha256');
timeZoneHash.update(JSON.stringify(Intl.supportedValuesOf('timeZone')));
for (const region of [
  ...Array.from({ length: 1000 }, (_, i) => String(i).padStart(3, '0')),
  ...Array.from({ length: 676 }, (_, i) =>
    String.fromCharCode(65 + Math.floor(i / 26), 65 + i % 26)),
]) {
  timeZoneHash.update(JSON.stringify(new Intl.Locale(`und-${region}`).getTimeZones()) + '\n');
}
assert.equal(timeZoneHash.digest('hex'),
             '372a5a7a9759bd059285d6e8abea6c8fb479633de2f81e70d569428358c375cd');
assert.equal(new Intl.Locale('en').getTimeZones(), undefined);
const originalTZ = process.env.TZ;
for (const [zone, date, suffix] of [
  ['UTC', '2024-07-01', 'GMT+0000 (Coordinated Universal Time)'],
  ['America/New_York', '2024-01-01', 'GMT-0500 (Eastern Standard Time)'],
  ['America/New_York', '2024-07-01', 'GMT-0400 (Eastern Daylight Time)'],
  ['Asia/Kathmandu', '2024-07-01', 'GMT+0545 (GMT+05:45)'],
  ['+05:45', '2024-07-01', 'GMT+0545 (GMT+05:45)'],
]) {
  process.env.TZ = zone;
  const actual = new Date(`${date}T12:00:00Z`).toString();
  assert.ok(actual.endsWith(suffix), `${zone}: ${actual}`);
}
if (originalTZ === undefined) delete process.env.TZ;
else process.env.TZ = originalTZ;
assert.equal(createHash('sha256').update(currencies.join(' ')).digest('hex'),
             'dbf76baf5dea46b41d8b33bf5d0f4df1dc78a2d52aaf01aaa46f70efe80fe07f');
const numberingSystems = Intl.supportedValuesOf('numberingSystem');
assert.equal(createHash('sha256').update(numberingSystems.join(' ')).digest('hex'),
             'ab57c262899d3aedd7fd3f32a6bce30fec87d53e255ef6e576390b80f84e72d6');
assert.equal(new Intl.NumberFormat('en-u-nu-mathbold').resolvedOptions().numberingSystem,
             'mathbold');
assert.equal(new Intl.NumberFormat('en-u-nu-roman').resolvedOptions().numberingSystem,
             'latn');
console.log('Locale canonicalization and negotiation contract passed');
