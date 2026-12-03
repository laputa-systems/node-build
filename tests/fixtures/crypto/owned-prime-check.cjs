'use strict';
const crypto = require('node:crypto');
const { Worker, isMainThread, parentPort } = require('node:worker_threads');

if (!isMainThread) {
  const prime = (1n << 2203n) - 1n;
  crypto.checkPrime(prime, { checks: 100000 }, () => {});
  parentPort.postMessage('started');
} else {
  const snapshot = (fn) => {
    try { return { value: fn() }; }
    catch (error) { return { name: error.name, code: error.code, message: error.message }; }
  };
  const asyncCheck = (candidate, options) => new Promise((resolve) => {
    try {
      crypto.checkPrime(candidate, options, (error, value) => resolve(error
        ? { name: error.name, code: error.code, message: error.message } : { value }));
    } catch (error) { resolve({ name: error.name, code: error.code, message: error.message }); }
  });
  (async () => {
    const output = [];
    const values = [0n, 1n, 2n, 3n, 4n, 97n, 101n, 561n, 1105n, 1729n,
      3215031751n, (1n << 127n) - 1n, (1n << 521n) - 1n];
    for (const value of values) {
      for (const checks of [0, 1, 64, 65]) {
        output.push([String(value), checks, snapshot(() => crypto.checkPrimeSync(value, { checks }))]);
        output.push([String(value), checks, await asyncCheck(value, { checks })]);
      }
    }
    const wideComposite = ((1n << 1279n) - 1n) * ((1n << 8191n) - 1n);
    output.push(['9470-bit-composite', snapshot(() => crypto.checkPrimeSync(wideComposite))]);
    for (const value of [Buffer.alloc(0), Buffer.from([0, 0, 101]),
      new DataView(Uint8Array.from([0, 101, 0]).buffer, 1, 1)]) {
      output.push(['buffer', snapshot(() => crypto.checkPrimeSync(value))]);
      output.push(['buffer', await asyncCheck(value, {})]);
    }
    output.push(['retired-generation', snapshot(() => crypto.generatePrimeSync(64))]);
    for (const value of [-1n, 10, '101']) output.push(['invalid', snapshot(() => crypto.checkPrimeSync(value))]);
    for (const checks of [-1, 2 ** 31, 1.5]) output.push(['invalid-checks', snapshot(() => crypto.checkPrimeSync(101n, { checks }))]);
    const mutable = Buffer.from([101]);
    const pending = asyncCheck(mutable, {});
    mutable[0] = 100;
    output.push(['input-copy', await pending]);
    const worker = new Worker(__filename);
    await new Promise((resolve, reject) => { worker.once('message', resolve); worker.once('error', reject); });
    await worker.terminate();
    output.push(['worker-terminated', true]);
    console.log(JSON.stringify(output));
  })().catch((error) => { console.error(error); process.exitCode = 1; });
}
