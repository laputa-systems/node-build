'use strict';
const fs = require('node:fs');
const { X509Certificate } = require('node:crypto');
const cases = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const certs = new Map();
const results = cases.map(([path, method, name, options]) => {
  if (!certs.has(path)) certs.set(path, new X509Certificate(fs.readFileSync(path)));
  try {
    const value = certs.get(path)[method](name, options);
    return value === undefined ? null : value;
  } catch (error) {
    return { code: error.code };
  }
});
process.stdout.write(JSON.stringify(results));
