'use strict';

const { createHash } = require('node:crypto');

const flags = ['i', 'iu', 'iv'];
const pairs = [
  ['k', '\u212a'],
  ['s', '\u017f'],
  ['ß', 'ẞ'],
  ['ß', 'ss'],
  ['ı', 'I'],
  ['İ', 'i'],
  ['Σ', 'ς'],
  ['µ', 'Μ'],
  ['ᾀ', 'ᾈ'],
  ['ᾀ', 'ἈΙ'],
  ['𐐀', '𐐨'],
  ['\ud800', '\ud801'],
  ['\ud800', '\ud800'],
];

const unicode = Array.from({ length: 0x110000 }, (_, c) => String.fromCodePoint(c)).join('\0');
const propertyNames = [
  'Any', 'ASCII', 'Assigned', 'Cn', 'Surrogate', 'LC', 'gc=Letter',
  'General_Category=Combining_Mark', 'sc=Grek', 'Script=Latin',
  'scx=Hira', 'Script_Extensions=Qaai', 'Script=Unknown', 'sc=Hrkt',
  'White_Space', 'space', 'Bidi_M', 'Changes_When_NFKC_Casefolded', 'IDS',
  'ExtPict', 'Lowercase_Letter', 'Alphabetic', 'Emoji', 'XIDC',
  'Basic_Emoji', 'Emoji_Keycap_Sequence', 'RGI_Emoji_Modifier_Sequence',
  'RGI_Emoji_Flag_Sequence', 'RGI_Emoji_Tag_Sequence', 'RGI_Emoji_ZWJ_Sequence',
  'RGI_Emoji', 'script=Latin', 'sc=latin', 'LowercaseLetter', 'Block=Basic_Latin',
  'Grapheme_Cluster_Break=Extend', 'Bidi_Control=Yes', 'Composition_Exclusion',
];
const properties = Object.fromEntries(propertyNames.map(name => [
  name, ['u', 'iu', 'v', 'iv'].map(flag => ['p', 'P'].map(kind => {
    let regexp;
    try {
      regexp = new RegExp(`\\${kind}{${name}}+`, flag + 'g');
    } catch (error) {
      if (error instanceof SyntaxError) return 'SyntaxError';
      throw error;
    }
    const hash = createHash('sha256');
    const matched = [];
    for (const match of unicode.matchAll(regexp)) {
      matched.push(match.index + ':' + match[0].length + ';');
      if (matched.length === 8192) {
        hash.update(matched.join(''));
        matched.length = 0;
      }
    }
    return hash.update(matched.join('')).digest('hex');
  })),
]));

const emojiProperties = [
  ['Basic_Emoji', '☺️', '☺'],
  ['Emoji_Keycap_Sequence', '7️⃣', '7⃣'],
  ['RGI_Emoji_Modifier_Sequence', '👍🏿', '👍'],
  ['RGI_Emoji_Flag_Sequence', '🇯🇵', '🇦🇦'],
  ['RGI_Emoji_Tag_Sequence', '\u{1f3f4}\u{e0067}\u{e0062}\u{e0065}\u{e006e}\u{e0067}\u{e007f}', '🏴'],
  ['RGI_Emoji_ZWJ_Sequence', '👩‍🚀', '👩🚀'],
  ['RGI_Emoji', '👩‍🚀', '👩🚀'],
].map(([prop, ...subjects]) => {
  const regexp = new RegExp(`^\\p{${prop}}$`, 'v');
  return subjects.map(subject => regexp.test(subject));
});

const cases = pairs.map(([a, b]) => flags.map(flag => {
  const tests = [
    [a, b],
    [b, a],
    [`[${a}]`, b],
    [`[^${a}]`, b],
    [`(${a})\\1`, a + b],
    [`(.)\\1`, a + b],
    [`(?:${a}z|${b}y)`, b + 'z'],
  ];
  return tests.map(([source, subject]) => {
    const regexp = new RegExp(`^(?:${source})$`, flag);
    return Array.from({ length: 4 }, () => +regexp.test(subject)).join('');
  });
}));

const sets = [
  ['[\\q{kx}&&\\q{KX}]', 'Kx'],
  ['[\\q{SS}--\\q{ß}]', 'ss'],
  ['[\\q{𐐀x}--\\q{𐐨X}]', '𐐨x'],
  ['[\\q{Σx}&&\\q{ςX}]', 'σx'],
].map(([source, subject]) => new RegExp(`^${source}$`, 'iv').test(subject));

console.log(JSON.stringify({ cases, sets, properties, emojiProperties }));
