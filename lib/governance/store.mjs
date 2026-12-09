import { requireEvidence } from '../checks.mjs';
import { CaseStore } from '../casebook/store.mjs';

const governanceSchema = `
CREATE TABLE gov_unit_evidence (
  release TEXT NOT NULL,
  unit TEXT NOT NULL,
  case_name TEXT NOT NULL,
  seal_digest TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('active', 'withdrawn')),
  seq INTEGER NOT NULL CHECK (seq >= 1),
  bound_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (release, unit)
) STRICT;
CREATE UNIQUE INDEX gov_case_binding ON gov_unit_evidence(case_name);
CREATE TABLE gov_unit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  release TEXT NOT NULL,
  unit TEXT NOT NULL,
  seq INTEGER NOT NULL,
  event TEXT NOT NULL CHECK (event IN ('bound', 'replaced', 'withdrawn')),
  case_name TEXT NOT NULL,
  seal_digest TEXT NOT NULL,
  prior_case TEXT,
  prior_seal TEXT,
  reason TEXT,
  at TEXT NOT NULL,
  UNIQUE (release, unit, seq)
) STRICT;
CREATE INDEX gov_unit_events_by_case ON gov_unit_events(case_name);
CREATE TABLE gov_approvals (
  receipt_id TEXT PRIMARY KEY,
  release TEXT NOT NULL,
  unit TEXT NOT NULL,
  case_name TEXT NOT NULL,
  seal_digest TEXT NOT NULL,
  trace TEXT NOT NULL,
  verdict TEXT NOT NULL,
  approver TEXT NOT NULL,
  created_at TEXT NOT NULL
) STRICT;
CREATE INDEX gov_approvals_by_unit ON gov_approvals(release, unit, created_at);
CREATE TABLE gov_published_units (
  release TEXT NOT NULL,
  unit TEXT NOT NULL,
  case_name TEXT NOT NULL,
  seal_digest TEXT NOT NULL,
  approval_receipt TEXT NOT NULL,
  published_at TEXT NOT NULL,
  PRIMARY KEY (release, unit)
) STRICT;
`;

function unitRow(row) {
  return {
    release: row.release,
    unit: row.unit,
    caseName: row.case_name,
    seal: row.seal_digest,
    state: row.state,
    seq: row.seq,
    boundAt: row.bound_at,
    updatedAt: row.updated_at
  };
}

function eventRow(row) {
  return {
    seq: row.seq,
    event: row.event,
    caseName: row.case_name,
    seal: row.seal_digest,
    priorCase: row.prior_case,
    priorSeal: row.prior_seal,
    reason: row.reason,
    at: row.at
  };
}

function approvalRow(row) {
  return {
    receipt: row.receipt_id,
    release: row.release,
    unit: row.unit,
    caseName: row.case_name,
    seal: row.seal_digest,
    trace: row.trace,
    verdict: row.verdict,
    approver: row.approver,
    createdAt: row.created_at
  };
}

function publishedRow(row) {
  return {
    release: row.release,
    unit: row.unit,
    caseName: row.case_name,
    seal: row.seal_digest,
    approvalReceipt: row.approval_receipt,
    publishedAt: row.published_at
  };
}

export class GovernanceStore extends CaseStore {
  constructor(path) {
    super(path);
    try {
      this.transaction(() => this.#ensureGovernanceTables());
    } catch (error) {
      this.close();
      throw error;
    }
  }

  #ensureGovernanceTables() {
    const exists = this.database
      .prepare("SELECT name FROM sqlite_schema WHERE name = 'gov_unit_evidence'").get();
    if (exists) {
      const required = ['gov_unit_events', 'gov_approvals', 'gov_published_units'];
      for (const name of required) {
        requireEvidence(
          this.database.prepare('SELECT name FROM sqlite_schema WHERE name = ?').get(name),
          'foreign-database', `治理账本缺少表 ${name}`);
      }
      return;
    }
    this.database.exec(governanceSchema);
  }

  currentEvidence(release, unit) {
    const row = this.database.prepare(
      'SELECT * FROM gov_unit_evidence WHERE release = ? AND unit = ?'
    ).get(release, unit);
    return row ? unitRow(row) : null;
  }

  evidenceForCase(caseName) {
    const row = this.database.prepare(
      'SELECT * FROM gov_unit_evidence WHERE case_name = ?'
    ).get(caseName);
    return row ? unitRow(row) : null;
  }

  caseEverBound(caseName) {
    const row = this.database.prepare(`
      SELECT release, unit FROM gov_unit_events
      WHERE case_name = ? ORDER BY id ASC LIMIT 1
    `).get(caseName);
    return row ? { release: row.release, unit: row.unit } : null;
  }

  unitsForRelease(release) {
    return this.database.prepare(
      'SELECT * FROM gov_unit_evidence WHERE release = ? ORDER BY unit'
    ).all(release).map(unitRow);
  }

  insertBinding(row, at) {
    this.database.prepare(`
      INSERT INTO gov_unit_evidence
        (release, unit, case_name, seal_digest, state, seq, bound_at, updated_at)
      VALUES (?, ?, ?, ?, 'active', 1, ?, ?)
    `).run(row.release, row.unit, row.caseName, row.seal, at, at);
    this.database.prepare(`
      INSERT INTO gov_unit_events
        (release, unit, seq, event, case_name, seal_digest, prior_case, prior_seal, reason, at)
      VALUES (?, ?, 1, 'bound', ?, ?, NULL, NULL, NULL, ?)
    `).run(row.release, row.unit, row.caseName, row.seal, at);
  }

  appendUnitEvent(row, event, prior, reason, at) {
    const nextSeq = prior.seq + 1;
    this.database.prepare(`
      UPDATE gov_unit_evidence
      SET case_name = ?, seal_digest = ?, state = ?, seq = ?, updated_at = ?
      WHERE release = ? AND unit = ?
    `).run(row.caseName, row.seal, row.state, nextSeq, at, row.release, row.unit);
    this.database.prepare(`
      INSERT INTO gov_unit_events
        (release, unit, seq, event, case_name, seal_digest, prior_case, prior_seal, reason, at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(row.release, row.unit, nextSeq, event, row.caseName, row.seal,
      prior.caseName, prior.seal, reason, at);
  }

  unitEvents(release, unit) {
    return this.database.prepare(`
      SELECT * FROM gov_unit_events WHERE release = ? AND unit = ? ORDER BY seq
    `).all(release, unit).map(eventRow);
  }

  latestEventForCase(caseName) {
    const row = this.database.prepare(`
      SELECT * FROM gov_unit_events WHERE case_name = ? ORDER BY id DESC LIMIT 1
    `).get(caseName);
    return row ? eventRow(row) : null;
  }

  saveApproval(row, at) {
    const existed = this.approval(row.receipt) !== null;
    this.database.prepare(`
      INSERT INTO gov_approvals
        (receipt_id, release, unit, case_name, seal_digest, trace, verdict, approver, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT (receipt_id) DO NOTHING
    `).run(row.receipt, row.release, row.unit, row.caseName, row.seal,
      row.trace, row.verdict, row.approver, at);
    return !existed;
  }

  approval(receipt) {
    const row = this.database.prepare(
      'SELECT * FROM gov_approvals WHERE receipt_id = ?'
    ).get(receipt);
    return row ? approvalRow(row) : null;
  }

  approvalsForUnit(release, unit) {
    return this.database.prepare(`
      SELECT * FROM gov_approvals WHERE release = ? AND unit = ? ORDER BY created_at, receipt_id
    `).all(release, unit).map(approvalRow);
  }

  approvalForSeal(release, unit, seal) {
    const row = this.database.prepare(`
      SELECT * FROM gov_approvals
      WHERE release = ? AND unit = ? AND seal_digest = ?
      ORDER BY created_at DESC, receipt_id DESC LIMIT 1
    `).get(release, unit, seal);
    return row ? approvalRow(row) : null;
  }

  publishUnit(row, at) {
    const existed = this.publishedUnit(row.release, row.unit) !== null;
    this.database.prepare(`
      INSERT INTO gov_published_units
        (release, unit, case_name, seal_digest, approval_receipt, published_at)
      VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT (release, unit) DO NOTHING
    `).run(row.release, row.unit, row.caseName, row.seal, row.approvalReceipt, at);
    return !existed;
  }

  publishedUnit(release, unit) {
    const row = this.database.prepare(
      'SELECT * FROM gov_published_units WHERE release = ? AND unit = ?'
    ).get(release, unit);
    return row ? publishedRow(row) : null;
  }

  publishedForRelease(release) {
    return this.database.prepare(
      'SELECT * FROM gov_published_units WHERE release = ? ORDER BY unit'
    ).all(release).map(publishedRow);
  }
}
