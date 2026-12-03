'use strict';

const tls = require('node:tls');
const names = [
  'HIGH', 'ALL', 'ECDHE', 'kEECDH', 'AESGCM', 'AES', 'AES128', 'AES256', 'CHACHA20',
  'aRSA', 'aECDSA', 'aNULL', 'eNULL', 'EXPORT', 'DES', 'RC4', 'MD5', 'PSK', 'SRP', 'CAMELLIA',
  'DHE-RSA-AES128-GCM-SHA256', 'ECDHE-RSA-AES128-SHA256', 'DHE-RSA-AES128-SHA256',
  'ECDHE-RSA-AES256-SHA384', 'DHE-RSA-AES256-SHA384', 'ECDHE-RSA-AES256-SHA256',
  'DHE-RSA-AES256-SHA256', 'ECDHE-ECDSA-AES256-GCM-SHA384', 'ECDHE-RSA-AES256-GCM-SHA384',
  'ECDHE-ECDSA-CHACHA20-POLY1305', 'ECDHE-RSA-CHACHA20-POLY1305',
  'ECDHE-ECDSA-AES128-GCM-SHA256', 'ECDHE-RSA-AES128-GCM-SHA256',
];
const expressions = ['', ':', '::', 'DEFAULT', 'HIGH:!HIGH', 'DEFAULT:-ALL:aNULL',
                     'DEFAULT:-ALL:SRP', 'HIGH:!HIGH:aNULL', ...names];
for (const first of names) {
  for (const second of names) {
    expressions.push(`${first}+${second}`, `${first}:!${second}`,
                     `${first}:-${second}:${second}`, `DEFAULT:-${first}:${second}`);
  }
}
let seed = 0x7248563;
for (let i = 0; i < 512; i++) {
  const rules = [];
  for (let j = 0; j < 5; j++) {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    const op = ['', '!', '-', '+'][(seed >>> 16) % 4];
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    rules.push(op + names[seed % names.length]);
  }
  expressions.push(rules.join(':'));
}
const result = expressions.map((expression) => {
  try {
    tls.createSecureContext().context.setCiphers(expression);
    return 'ok';
  } catch (error) {
    return error.code || 'no-code';
  }
});
process.stdout.write(JSON.stringify({ expressions, result }));
