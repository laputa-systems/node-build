const assert = require('node:assert/strict');

const fake = process.env.NODE_ICU4X_TEST_ONE_GRAPHEME === '1';
if (process.env.NODE_ICU4X_TEST_CHANGE_PATH === '1') {
  process.env.NODE_EXPERIMENTAL_ICU4X_SEGMENTER = '/nonexistent/icu4x-segmenter.so';
}
for (const locale of ['en', 'en-US', 'fr', 'ja', 'th', 'zz-ZZ']) {
  const segmenter = new Intl.Segmenter(locale, { granularity: 'grapheme' });
  const text = segmenter.segment('ab');
  const expected = fake ? ['ab'] : ['a', 'b'];
  assert.deepEqual([...text].map(part => part.segment), expected, locale);
  const first = text[Symbol.iterator]();
  const second = text[Symbol.iterator]();
  assert.equal(first.next().value.segment, expected[0], locale);
  assert.equal(second.next().value.segment, expected[0], locale);
  assert.equal(text.containing(1).segment, fake ? 'ab' : 'b', locale);
  assert.equal(first.next().done, fake, locale);
  assert.equal(second.next().done, fake, locale);
}
const words = new Intl.Segmenter('en', { granularity: 'word' }).segment('Hi!');
assert.deepEqual([...words].map(part => [part.segment, part.isWordLike]), [['Hi', true], ['!', false]]);
