'use strict';

const configurations = [
  ...['conjunction', 'disjunction', 'unit'].flatMap(type =>
    ['long', 'short', 'narrow'].map(style => ['en', { type, style }])),
  ['es'], ['es', { type: 'disjunction' }], ['he'], ['ar'], ['fr'],
  ['fr-CA', { style: 'short' }], ['ja'], ['zh-Hant'], ['de'], ['ru'],
  [['xyz', 'es-MX', 'en'], { localeMatcher: 'lookup' }],
];
const inputs = [
  [], [''], ['solo'], ['', ''], ['', 'x', ''],
  ['x', 'x'], ['x', 'x', 'x'], ['a, b', ' and ', 'x', 'x'],
  ['cat', 'iguana'], ['cat', 'hielo'], ['cat', 'hijo'], ['uno', '8'],
  ['uno', '11'], ['uno', 'oso'], ['בית', 'ספר'], ['בית', 'English'],
  ['בית', '😀'], ['בית', '\ud800'], ['\udfff', 'x', '\ud800'],
  ['x', '\0', 'e\u0301'], ['', '', '', ''], ['a', '', 'b', ''],
  ['uno', '11.000'], ['uno', '11 casas'], ['uno', '11manzanas'],
  ['uno', '11,0'], ['uno', '11\u202f000'], ['uno', '11000'],
];
const options = configurations.map(args => {
  const formatter = new Intl.ListFormat(...args);
  return [formatter.resolvedOptions(), inputs.map(values => [
    formatter.format(values), formatter.formatToParts(values),
  ])];
});
const errors = [
  () => new Intl.ListFormat('en', { type: 'invalid' }),
  () => new Intl.ListFormat('en', { style: 'invalid' }),
  () => new Intl.ListFormat().format(['a', 1]),
  () => new Intl.ListFormat().formatToParts([null]),
].map(invoke => {
  try { invoke(); } catch (error) { return error.name; }
  return 'accepted';
});
const locales = ['en', 'de', 'es-MX', 'fr-CA', 'he', 'zh-Hant', 'ar', 'ja', 'gsw', 'xyz'];
const lookup = ['en-US', 'en-US-u-va-posix', 'fr-FR', 'ja-JP', 'sr-Latn-RS', 'aa-ET']
  .map(locale => {
    const options = { localeMatcher: 'lookup' };
    return [
      new Intl.ListFormat(locale, options).resolvedOptions().locale,
      Intl.ListFormat.supportedLocalesOf(locale, options),
    ];
  });
console.log(JSON.stringify({ options, supported: Intl.ListFormat.supportedLocalesOf(locales), errors, lookup }));
