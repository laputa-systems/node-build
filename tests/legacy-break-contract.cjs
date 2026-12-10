'use strict';

const assert = require('node:assert/strict');
const { Iterator } = require(process.argv[2]);

assert.equal(Intl.v8BreakIterator, undefined);
assert.equal(typeof Iterator, 'function');

for (const [type, boundaries] of [
  ['character', [1, 2, 3, 4, 5, 6]],
  ['word', [2, 3, 5, 6]],
  ['line', [3, 6]],
  ['sentence', [6]],
]) {
  const iterator = new Iterator('en', { type });
  assert.equal(iterator.resolvedOptions().type, type);
  assert.equal(iterator.resolvedOptions().locale, 'en');
  assert.equal(iterator.current(), 0);
  assert.equal(iterator.next(), -1);
  iterator.adoptText('He is.');
  assert.equal(iterator.first(), 0);
  assert.deepEqual(boundaries.map(() => iterator.next()), boundaries);
  assert.equal(iterator.next(), -1);
  assert.equal(iterator.next(), -1);
  assert.equal(iterator.current(), 6);
  assert.equal(iterator.first(), 0);
  iterator.adoptText('');
  assert.equal(iterator.next(), -1);
  assert.equal(iterator.current(), 0);
}

const words = new Iterator('en', { type: 'word' });
words.adoptText('a 123');
for (const [offset, status] of [[1, 'letter'], [2, 'none'], [5, 'number']]) {
  assert.equal(words.next(), offset);
  assert.equal(words.breakType(), status);
}
assert.equal(words.next(), -1);
assert.equal(words.breakType(), 'number');
assert.equal(words.first(), 0);
assert.equal(words.breakType(), 'none');
words.adoptText('カ');
assert.equal(words.next(), 1);
assert.equal(words.breakType(), 'ideo');

const characters = new Iterator('en', { type: 'character' });
characters.adoptText('a😀b');
assert.equal(characters.next(), 1);
const independent = new Iterator('en', { type: 'character' });
independent.adoptText('xyz');
assert.equal(independent.next(), 1);
assert.equal(characters.next(), 3);
independent.adoptText('β');
assert.equal(independent.current(), 0);
assert.equal(independent.next(), 1);
assert.equal(characters.next(), 4);
console.log('Raw V8 break iteration contract passed');
