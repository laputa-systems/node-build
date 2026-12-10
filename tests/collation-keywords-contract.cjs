'use strict';

const locales = [
  'en', 'de-AT', 'ars', 'zh-TW', 'es', 'si', 'yue-Hans', 'zh-Latn',
  'en-u-co-phonebk', 'en-u-co-unknown', 'en-u-co-search',
];
console.log(JSON.stringify({
  keywords: Intl.supportedValuesOf('collation'),
  locales: locales.map(locale => new Intl.Locale(locale).getCollations()),
}));
