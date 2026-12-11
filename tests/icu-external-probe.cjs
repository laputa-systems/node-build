const locales = ['en-US', 'de-DE', 'ar-EG', 'ja-JP-u-ca-japanese'];
const date = new Date('2020-01-02T03:04:05Z');
const rows = locales.map(locale => ({
  requested: locale,
  number: new Intl.NumberFormat(locale).format(1234567.89),
  numberLocale: new Intl.NumberFormat(locale).resolvedOptions().locale,
  date: new Intl.DateTimeFormat(locale, {dateStyle: 'long', timeZone: 'UTC'}).format(date),
  dateLocale: new Intl.DateTimeFormat(locale, {dateStyle: 'long', timeZone: 'UTC'}).resolvedOptions().locale,
}));
console.log(JSON.stringify({node: process.version, icu: process.versions.icu, small: process.config.variables.icu_small, rows}));
