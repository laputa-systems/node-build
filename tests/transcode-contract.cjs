'use strict';

const { transcode } = require('node:buffer');
const { createHash } = require('node:crypto');

const encodings = ['ascii', 'latin1', 'utf8', 'utf16le'];
const inputs = [
  '', '00417f80afff', 'efbbbf41', 'c0af', 'e282', 'ed9fbfeda080',
  'f0908080f4908080', 'f09080ff', '6100ff', '610000d8ff', '00dc00dc',
  '00d800d8ff', '00d800dcff', 'fffe', 'feff', '3dd800de',
];
const text = 'a\u00ad\u034f\u200b\u200d\ufe0f\ufeff\u{e0100}z';
inputs.push(Buffer.from(text, 'utf8').toString('hex'));
inputs.push(Buffer.from(text, 'utf16le').toString('hex'));
for (let i = 0; i <= 255; i++) {
  inputs.push(i.toString(16).padStart(2, '0'));
}
const digest = createHash('sha256');
for (const from of [...encodings, 'base64']) {
  for (const to of [...encodings, 'hex']) {
    for (const input of inputs) {
      const bytes = Buffer.from(`00${input}00`, 'hex');
      const source = bytes.subarray(1, -1);
      try {
        digest.update(JSON.stringify([from, to, input, transcode(source, from, to).toString('hex')]));
      } catch ({ code, errno, message }) {
        digest.update(JSON.stringify([from, to, input, code, errno, message]));
      }
    }
  }
}
console.log(JSON.stringify(digest.digest('hex')));
