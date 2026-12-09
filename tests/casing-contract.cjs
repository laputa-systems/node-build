'use strict';

const inputs = [
  '', 'ASCII mixed Case', 'ßµÿé', 'Straße ſ ﬃ', 'և Երևանի',
  'ΟΣ ΟΣΑ Σ Σ\u0301 ΑΣ\u0301 ΑΣ\u0301Β', 'άδικος Μαΐου ή ή ϊυ ΐ',
  'I İ i ı I\u0307 I\u0323\u0307', 'I\u0301 J\u0301 Ì Í Ĩ i\u0307 j\u0307',
  'Σ\ud800Α ΑΣ\udc00Α \ud800\udc00\udc00', '\u{10400}\u{10428}',
  '\u{16ea0}\u{16ebb}', '\u{1e9e}ß'.repeat(20),
  'Σ\u0308 ῥ\u0344 άι α\u0301ι α\u0344ι ᾀ\u0345\u0345 ή \u0308η\u0301\ud800',
];
const locales = ['en', 'tr-Latn-TR', 'az', 'el-GR', 'lt', 'hy', ['fr', 'tr']];
const cases = inputs.map(s => [
  s.toLowerCase(), s.toUpperCase(),
  ...locales.map(locale => [s.toLocaleLowerCase(locale), s.toLocaleUpperCase(locale)]),
]);

const calls = [];
const receiver = { toString() { calls.push('receiver'); return 'I'; } };
const first = { toString() { calls.push('first locale'); return 'tr'; } };
const list = { length: 2, get 0() { calls.push('get 0'); return first; },
  get 1() { calls.push('get 1'); throw Error('not requested'); } };
const coerced = String.prototype.toLocaleLowerCase.call(receiver, list);
const error = fn => {
  try { fn(); } catch (e) { return e.name; }
};
const errors = [
  error(() => ''.toLocaleLowerCase('not_a_locale')),
  error(() => ''.toLocaleUpperCase([true])),
  error(() => String.prototype.toUpperCase.call(null)),
  error(() => String.prototype.toLocaleUpperCase.call(Symbol())),
];
console.log(JSON.stringify({ cases, coerced, calls, errors }));
