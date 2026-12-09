'use strict';

const { internalBinding } = require('internal/test/binding');
const { getStringWidth } = internalBinding('icu');
const points = [
  0x0024, 0x005f, 0x00aa, 0x00b7, 0x0301, 0x037a, 0x1369, 0x1885, 0x2118,
  0x309b, 0x200c, 0x200d, 0x10400, 0x16ea0, 0x1f600, 0xd800,
];
function parses(code) {
  try {
    return new Function(code)();
  } catch (error) {
    if (error instanceof SyntaxError) return false;
    throw error;
  }
}
const identifiers = points.map(cp => {
  const c = String.fromCodePoint(cp);
  const escape = '\\u{' + cp.toString(16) + '}';
  return [c, escape].map(s => [
    parses(`let ${s} = true; return ${s}`),
    parses(`let a${s} = true; return a${s}`),
  ]);
});
const whiteSpace = [
  '\u0009', '\u000b', '\u000c', '\u00a0', '\u1680', '\u180e', '\u2000',
  '\u200b', '\u2028', '\u2029', '\u202f', '\u205f', '\u3000', '\ufeff',
].map(c => [parses(`let${c}a = true; return a`), c.trim().length]);
const widths = [
  'a', 'あ', 'Ａ', 'ｱ', '·', '\u00ad', '\u0000', '\u0301', '\u20dd', '\u200d',
  '😀', '🏻', '👩‍💻', '\u2708\ufe0f', '\ud800', '\u{10ffff}', '\u{31350}',
].map(s => [
  getStringWidth(s), getStringWidth(s, true, true), getStringWidth(s, false, false),
  getStringWidth(s, true, false),
]);
console.log(JSON.stringify({ identifiers, whiteSpace, widths }));
