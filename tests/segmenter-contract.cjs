const locales = ['en', 'en-US', 'fr', 'ja', 'th', 'zh', 'ar', 'und', 'zz-ZZ'];
const granularities = ['grapheme', 'word', 'sentence'];
const cases = [
  ['empty', 'en', ''],
  ['ascii', 'en', 'Hello, world! 42. Next?'],
  ['combining', 'en', 'Cafe\u0301 e\u0301\u0327'],
  ['emoji', 'en', 'A👩🏽‍💻🇺🇸\r\nB'],
  ['surrogates', 'en', 'x\ud800y\udc00z😀'],
  ['japanese', 'ja', '日本語の文章です。次です。'],
  ['japanese-short', 'ja', '今日は天気'],
  ['thai', 'th', 'ภาษาไทยทดสอบการแบ่งคำ'],
  ['chinese', 'zh', '中文分词测试。下一句！'],
  ['arabic', 'ar', 'مرحبا بالعالم. ١٢٣'],
];

function captureError(fn) {
  try {
    return { value: fn() };
  } catch (error) {
    return { error: error.name };
  }
}

function snapshot(locale, granularity, input) {
  const segmenter = new Intl.Segmenter(locale, { granularity });
  const segments = segmenter.segment(input);
  const first = segments[Symbol.iterator]();
  const second = segments[Symbol.iterator]();
  const a = first.next();
  const b = second.next();
  const containing = Array.from({ length: input.length + 2 }, (_, i) =>
    segments.containing(i - 1) ?? null);
  const afterContaining = first.next();
  const restFirst = [...first];
  const restSecond = [...second];
  return {
    resolved: segmenter.resolvedOptions(),
    entries: [...segments],
    containing,
    interleaved: [a, b, afterContaining, restFirst, restSecond, first.next(), first.next()],
    containingCoercions: [undefined, NaN, 1.9, -0.5, Infinity, -Infinity, '2'].map(value =>
      segments.containing(value) ?? null),
  };
}

const result = {
  resolutions: locales.flatMap(locale => granularities.map(granularity => ({
    locale,
    granularity,
    supported: Intl.Segmenter.supportedLocalesOf([locale]),
    resolved: new Intl.Segmenter(locale, { granularity }).resolvedOptions(),
  }))),
  cases: cases.flatMap(([name, locale, input]) => granularities.map(granularity => ({
    name, locale, granularity, input, result: snapshot(locale, granularity, input),
  }))),
  errors: {
    granularity: captureError(() => new Intl.Segmenter('en', { granularity: 'line' })),
    invalidLocale: captureError(() => new Intl.Segmenter('not_a_locale')),
    invalidReceiver: captureError(() => Intl.Segmenter.prototype.segment.call({}, 'a')),
    invalidContaining: captureError(() => new Intl.Segmenter().segment('a').containing(1n)),
  },
};

const rows = (items) => items.map((item) => `    ${JSON.stringify(item)}`).join(',\n');
process.stdout.write(`{\n  "resolutions": [\n${rows(result.resolutions)}\n  ],\n  "cases": [\n${rows(result.cases)}\n  ],\n  "errors": ${JSON.stringify(result.errors)}\n}\n`);
