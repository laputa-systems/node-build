'use strict';

const { createHash } = require('node:crypto');

const samples = {
  'utf-16le': ['fffe41003dd800de', '00d861', '00dc0000', '00d800d800dc', 'aafffe'],
  'utf-16be': ['feff0041d83dde00', 'd80061', 'dc000000', 'd800d800dc00', 'aafeff'],
  'gbk': ['41d6d09439fc3642', '813081', '813041', '81ff41', '80'],
  'gb18030': ['41d6d09439fc3642', '813081', '813041', '81ff41', '80'],
  'big5': ['41a4a4a4e542', '8740', '88a362', '818041', 'a4'],
  'euc-jp': ['41a4a28ea68fa2af42', '8fa2', '8fa241', 'a48041', '8eff'],
  'euc-kr': ['41b0a1c7d142', '814141', '81ff41', 'b0'],
  'shift_jis': ['4182a0a642', '82', '824141', '82ff41', '80a0'],
  'iso-2022-jp': ['411b244224221b284242', '1b2428', '1b244224', '1b284a5c7e1b2842', '1bff41'],
  'replacement': ['41'],
};

function capture(fn) {
  try {
    return fn();
  } catch ({ name, code }) {
    return { name, code };
  }
}

const results = {};
for (const [label, examples] of Object.entries(samples)) {
  const hash = createHash('sha256');
  for (const fatal of [false, true]) {
    for (const ignoreBOM of [false, true]) {
      for (const example of examples) {
        const bytes = Buffer.from(example, 'hex');
        for (let split = 0; split <= bytes.length; split++) {
          const row = capture(() => {
            const decoder = new TextDecoder(label, { fatal, ignoreBOM });
            return [
              decoder.encoding,
              capture(() => decoder.decode(bytes.subarray(0, split), { stream: true })),
              capture(() => decoder.decode(undefined, { stream: true })),
              capture(() => decoder.decode(bytes.subarray(split), { stream: true })),
              capture(() => decoder.decode()),
              capture(() => decoder.decode(bytes)),
              capture(() => decoder.decode(Buffer.from(samples[label][0], 'hex'))),
            ];
          });
          hash.update(JSON.stringify(row) + '\n');
        }
      }
    }
  }
  results[label] = hash.digest('hex');
}
console.log(JSON.stringify(results, null, 2));
