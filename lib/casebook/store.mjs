import { DatabaseSync } from 'node:sqlite';
import { requireEvidence } from '../checks.mjs';

const applicationId = 1112689713;
const schemaVersion = 1;

const schema = `
CREATE TABLE catalogs (
  digest TEXT PRIMARY KEY,
  snapshot TEXT NOT NULL
) STRICT;
CREATE TABLE cases (
  name TEXT PRIMARY KEY,
  trace TEXT NOT NULL UNIQUE,
  release TEXT NOT NULL,
  catalog_digest TEXT NOT NULL REFERENCES catalogs(digest),
  policy_digest TEXT NOT NULL,
  policy TEXT NOT NULL
) STRICT;
CREATE TABLE packets (
  name TEXT NOT NULL REFERENCES cases(name),
  first INTEGER NOT NULL CHECK (first >= 1),
  last INTEGER NOT NULL CHECK (last >= first),
  checksum TEXT NOT NULL,
  size INTEGER NOT NULL,
  records INTEGER NOT NULL CHECK (records >= 1),
  terminal INTEGER NOT NULL CHECK (terminal IN (0, 1)),
  bytes BLOB NOT NULL CHECK (length(bytes) = size),
  PRIMARY KEY (name, first)
) STRICT;
CREATE INDEX packets_by_end ON packets(name, last);
CREATE UNIQUE INDEX one_terminal ON packets(name) WHERE terminal = 1;
CREATE TABLE seals (
  name TEXT PRIMARY KEY REFERENCES cases(name),
  digest TEXT NOT NULL,
  report TEXT NOT NULL
) STRICT;
PRAGMA application_id = ${applicationId};
PRAGMA user_version = ${schemaVersion};
`;

function packetRow(row) {
  return {
    first: row.first,
    last: row.last,
    checksum: row.checksum,
    size: row.size,
    records: row.records,
    terminal: Boolean(row.terminal)
  };
}

export class CaseStore {
  #db;

  constructor(path) {
    this.#db = new DatabaseSync(path, { enableForeignKeyConstraints: true });
    try {
      this.#db.exec('PRAGMA busy_timeout = 5000;');
      this.transaction(() => {
        const id = this.#db.prepare('PRAGMA application_id').get().application_id;
        const version = this.#db.prepare('PRAGMA user_version').get().user_version;
        if (id === applicationId && version === schemaVersion) {
          return;
        }
        const objects = this.#db.prepare("SELECT name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'").all();
        requireEvidence(id === 0 && version === 0 && !objects.length, 'foreign-database',
          'Database is not an empty file or a supported Boreal ledger');
        this.#db.exec(schema);
      });
    } catch (error) {
      this.#db.close();
      throw error;
    }
  }

  close() {
    this.#db.close();
  }

  get database() {
    return this.#db;
  }

  transaction(action, mode = 'write') {
    this.#db.exec(mode === 'read' ? 'BEGIN' : 'BEGIN IMMEDIATE');
    try {
      const result = action();
      this.#db.exec('COMMIT');
      return result;
    } catch (error) {
      this.#db.exec('ROLLBACK');
      throw error;
    }
  }

  catalog(hash) {
    return this.#db.prepare('SELECT snapshot FROM catalogs WHERE digest = ?').get(hash)?.snapshot;
  }

  saveCatalog(hash, snapshot) {
    const inserted = this.#db.prepare(
      'INSERT INTO catalogs VALUES (?, ?) ON CONFLICT (digest) DO NOTHING'
    ).run(hash, snapshot).changes;
    requireEvidence(inserted || this.catalog(hash) === snapshot, 'catalog-mismatch',
      'The stored catalog differs from the supplied snapshot for this digest');
    return Boolean(inserted);
  }

  case(name) {
    return this.#db.prepare(`
      SELECT name, trace, release, catalog_digest AS catalog, policy_digest AS policyDigest, policy
      FROM cases WHERE name = ?
    `).get(name);
  }

  caseUsingTrace(trace) {
    return this.#db.prepare('SELECT name FROM cases WHERE trace = ?').get(trace)?.name;
  }

  saveCase(data) {
    this.#db.prepare('INSERT INTO cases VALUES (?, ?, ?, ?, ?, ?)')
      .run(data.name, data.trace, data.release, data.catalog, data.policyDigest, data.policy);
  }

  metadata(name) {
    return this.#db.prepare(`
      SELECT first, last, checksum, size, records, terminal FROM packets WHERE name = ? ORDER BY first
    `).all(name).map(packetRow);
  }

  packet(name, first) {
    return this.#db.prepare('SELECT bytes FROM packets WHERE name = ? AND first = ?').get(name, first)?.bytes;
  }

  savePacket(name, packet, bytes) {
    this.#db.prepare('INSERT INTO packets VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
      .run(name, packet.first, packet.last, packet.checksum, bytes.length,
        packet.events.length, Number(packet.terminal), bytes);
  }

  seal(name) {
    return this.#db.prepare('SELECT digest, report FROM seals WHERE name = ?').get(name);
  }

  saveSeal(name, digest, report) {
    this.#db.prepare('INSERT INTO seals VALUES (?, ?, ?)').run(name, digest, report);
  }

  casesForRelease(release) {
    return this.#db.prepare(`
      SELECT cases.name, cases.trace, cases.catalog_digest AS catalog, seals.digest AS seal
      FROM cases LEFT JOIN seals ON cases.name = seals.name
      WHERE cases.release = ? ORDER BY cases.name
    `).all(release).map(row => ({ ...row }));
  }
}
