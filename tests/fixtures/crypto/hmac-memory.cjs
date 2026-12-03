'use strict';

const assert = require('node:assert/strict');
const { createHmac } = require('node:crypto');
const { getHeapSnapshot } = require('node:v8');

globalThis.hmacs = [createHmac('sha256', 'key'), createHmac('sha256', 'key')];
globalThis.hmacs[1].digest();
const chunks = [];
const snapshot = getHeapSnapshot();
snapshot.on('data', (chunk) => chunks.push(chunk));
snapshot.on('end', () => {
  const heap = JSON.parse(Buffer.concat(chunks));
  const nf = heap.snapshot.meta.node_fields;
  const ef = heap.snapshot.meta.edge_fields;
  const { nodes, edges, strings } = heap;
  const contexts = [];
  let edgeOffset = 0;
  for (let i = 0; i < nodes.length; i += nf.length) {
    const count = nodes[i + nf.indexOf('edge_count')];
    if (strings[nodes[i + nf.indexOf('name')]] === 'Node / Hmac') {
      let size = 0;
      for (let j = 0; j < count; j++) {
        const e = edgeOffset + j * ef.length;
        const name = strings[edges[e + ef.indexOf('name_or_index')]];
        if (name === 'context') {
          const target = edges[e + ef.indexOf('to_node')];
          size += nodes[target + nf.indexOf('self_size')];
        }
      }
      contexts.push(size);
    }
    edgeOffset += count * ef.length;
  }
  assert.equal(contexts.length, 2);
  contexts.sort((a, b) => a - b);
  assert.equal(contexts[0], 0);
  assert.ok(contexts[1] > 0);
});
