import assert from "node:assert/strict";
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

const [operation, packet] = process.argv.slice(2);
assert.ok(
  process.argv.length === 4 && (operation === "create" || operation === "query") && packet,
  "usage: node sqlite-packet.mjs <create|query> <packet-directory>",
);

const passagesTable = "CREATE VIRTUAL TABLE passages USING fts5(" +
  "passageId UNINDEXED, derivativeId UNINDEXED, sourceId UNINDEXED, revisionId UNINDEXED, " +
  "extractorName UNINDEXED, extractorVersion UNINDEXED, startByte UNINDEXED, endByte UNINDEXED, body)";
const passageId = "1".repeat(64);
const sourceId = "a".repeat(64);
const passage = "Bzip2 sorts blocks with the Burrows-Wheeler transform.";

if (operation === "create") mkdirSync(packet, { mode: 0o700 });
const db = new DatabaseSync(join(packet, "index.sqlite"), {
  readOnly: operation === "query",
  allowExtension: false,
});
try {
  if (operation === "create") {
    db.exec(`PRAGMA journal_mode = DELETE; BEGIN; ${passagesTable};`);
    const insert = db.prepare("INSERT INTO passages VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)");
    const add = (id, source, body) => {
      insert.run(id, "c".repeat(64), source, "d".repeat(64),
        "fixture", "1", 0n, BigInt(Buffer.byteLength(body)), body);
    };
    add(passageId, sourceId, passage);
    add("2".repeat(64), "b".repeat(64), "Burrows-Wheeler transform from a different source.");
    add("3".repeat(64), sourceId, "This passage describes archive checksums.");
    db.exec("COMMIT");
  }

  db.exec("PRAGMA trusted_schema = OFF; BEGIN");
  assert.equal(db.prepare("PRAGMA integrity_check('passages')").get().integrity_check, "ok");
  const hits = db.prepare(`
    SELECT CASE WHEN octet_length(passageId) = 64 THEN passageId END AS passageId, body
    FROM passages WHERE passages MATCH ? AND (? IS NULL OR sourceId = ?)
    ORDER BY bm25(passages), passageId LIMIT ?
  `).all('"Burrows-Wheeler transform"', sourceId, sourceId, 5);
  assert.deepEqual(hits.map((row) => [row.passageId, row.body]), [[passageId, passage]]);
  const { sqlite } = db.prepare("SELECT sqlite_version() AS sqlite").get();
  console.log(JSON.stringify({ operation, node: process.version, arch: process.arch, sqlite, passageId, passage }));
} finally {
  db.close();
}
