'use strict';

const pairs = [
  ['', '\u0000'], ['a', 'A'], ['a', 'á'], ['Á', 'a\u0301'], ['Å', 'A\u030a'],
  ['a-b', 'ab'], ['ก-ข', 'กข'], ['a$', 'a'], ['file2', 'file10'], ['02', '2'],
  ['2', '٢'], ['ß', 'ss'], ['ä', 'ae'], ['å', 'z'], ['ä', 'z'], ['ı', 'I'],
  ['i', 'İ'], ['か', 'カ'], ['が', 'か'], ['阿', '八'], ['\ud800', '\ufffd'],
  ['\ud800', '\ud801'], ['\udfff', '\u{10000}'], ['😀', '😃'],
  ['\u0378', '\ud800'], ['\udfff', '\ue000'], ['\ud800\u0301', '\ud800\u0300'],
  ['a\ud800x', 'a\ud800y'], ['\ud800\u0301', '\ud800\u0341'], ['č', 'cŠ'],
  ['㐁', '釜'],
];

const configurations = [
  [], ['en'], ['en', { sensitivity: 'base' }], ['en', { sensitivity: 'accent' }],
  ['en', { sensitivity: 'case' }], ['en', { sensitivity: 'variant' }],
  ['en', { caseFirst: 'upper' }], ['en', { caseFirst: 'lower' }],
  ['en', { ignorePunctuation: true }], ['en-u-kn-kf-upper'],
  ['en-u-kn-kf-upper', { numeric: false, caseFirst: 'false' }],
  ['en', { numeric: true }], ['de-u-co-phonebk'], ['de', { collation: 'phonebk' }],
  ['de', { usage: 'search', collation: 'phonebk' }],
  ['de-u-co-phonebk', { usage: 'search' }], ['sv'], ['da'],
  ['th'], ['th', { ignorePunctuation: false }], ['tr'], ['ja'], ['zh'],
  ['zh-u-co-stroke'], ['zh-u-co-unihan'], ['es-u-co-trad'], ['und'],
  ['en-u-co-foobar'], ['en', { collation: 'foobar' }], [['xyz', 'fr-CA', 'en']],
  ['en-US-u-va-posix'], ['en-US-u-va-posix', { sensitivity: 'base' }],
  ['nb'], ['nn', { usage: 'search' }], ['bs-Cyrl', { usage: 'search' }],
];
const options = configurations.map(args => {
  const collator = new Intl.Collator(...args);
  return [collator.resolvedOptions(), pairs.map(([a, b]) => [
    Math.sign(collator.compare(a, b)),
    Math.sign(a.localeCompare(b, ...args)),
  ])];
});
const locales = ['en', 'en-US', 'de', 'gsw', 'fr-CA', 'sv', 'th', 'tr', 'ja', 'zh-Hant', 'xyz'];
const errors = [
  ['en', { usage: 'unknown' }], ['en', { collation: 'not_valid' }],
  ['en', { caseFirst: 'none' }], ['en', { sensitivity: 'unknown' }],
].map(args => {
  try { new Intl.Collator(...args); } catch (error) { return error.name; }
  return 'accepted';
});
console.log(JSON.stringify({ options, supported: Intl.Collator.supportedLocalesOf(locales), errors }));
