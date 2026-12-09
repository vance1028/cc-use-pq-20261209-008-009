import { Casebook } from '../casebook/service.mjs';
import { EvidenceError, fields, identifier, requireEvidence } from '../checks.mjs';
import {
  approvalReceipt, approvalState, evidenceStates, namedScope, optionalReason, stamp, unitEvents
} from './domain.mjs';

const sqliteConstraint = 2067;
const sqlitePrimaryKey = 1555;

function constraintCode(error) {
  return error.code === 'SQLITE_CONSTRAINT_UNIQUE' ||
    error.errno === sqliteConstraint || error.errno === sqlitePrimaryKey;
}

export class GovernanceService {
  #store;
  #casebook;

  constructor(store) {
    this.#store = store;
    this.#casebook = new Casebook(store);
  }

  #sealedArchive(caseName) {
    identifier(caseName, 'case name');
    const view = this.#casebook.inspectWithinTransaction(caseName);
    requireEvidence(view.state === 'sealed', 'case-open',
      '单元只能采信已经封存的运行证据');
    const verdict = view.report.assessment.verdict;
    return {
      case: caseName,
      seal: view.digest,
      release: view.report.release,
      trace: view.report.trace,
      verdict
    };
  }

  #assertCaseUnattributed(caseName, release, unit) {
    const owner = this.#store.caseEverBound(caseName);
    requireEvidence(!owner || (owner.release === release && owner.unit === unit),
      'evidence-already-attributed', '该封存已归属另一个业务单元，不能跨单元采信');
  }

  bind(input) {
    fields(input, ['release', 'unit', 'case'], '单元绑定');
    const { release, unit } = namedScope(input, 'unit', 'release');
    return this.#store.transaction(() => {
      const archive = this.#sealedArchive(input.case);
      requireEvidence(archive.release === release, 'release-mismatch',
        '案件属于另一个发行版本，不能绑定到本单元');
      const prior = this.#store.currentEvidence(release, unit);
      if (prior) {
        requireEvidence(prior.caseName === archive.case && prior.seal === archive.seal,
          'unit-already-bound', '单元已采信另一份封存证据，请使用替换操作');
        return { release, unit, case: archive.case, seal: archive.seal, state: prior.state, created: false };
      }
      const foreign = this.#store.evidenceForCase(archive.case);
      requireEvidence(!foreign, 'evidence-already-attributed',
        '该封存已归属另一个业务单元，不能跨单元采信');
      this.#assertCaseUnattributed(archive.case, release, unit);
      const row = { release, unit, caseName: archive.case, seal: archive.seal };
      try {
        this.#store.insertBinding(row, stamp());
      } catch (error) {
        if (constraintCode(error)) {
          throw new EvidenceError('evidence-already-attributed',
            '该封存已归属另一个业务单元，不能跨单元采信');
        }
        throw error;
      }
      return { release, unit, case: archive.case, seal: archive.seal,
        state: evidenceStates.ACTIVE, created: true };
    });
  }

  #requireUnit(release, unit) {
    const evidence = this.#store.currentEvidence(release, unit);
    requireEvidence(evidence, 'unit-not-found', `发行 ${release} 下没有单元 ${unit}`);
    return evidence;
  }

  withdraw(input) {
    const names = Object.keys(input);
    requireEvidence(names.every(name => ['release', 'unit', 'case', 'reason'].includes(name)),
      'invalid-input', '撤回请求含有未知字段');
    const { release, unit } = namedScope(input, 'unit', 'release');
    if ('case' in input) {
      identifier(input.case, 'case name');
    }
    const reason = optionalReason(input.reason);
    return this.#store.transaction(() => {
      const prior = this.#requireUnit(release, unit);
      requireEvidence(!('case' in input) || input.case === prior.caseName,
        'evidence-not-current', '请求撤回的封存已不是该单元当前证据');
      if (prior.state === evidenceStates.WITHDRAWN) {
        return { release, unit, case: prior.caseName, seal: prior.seal,
          state: prior.state, seq: prior.seq, created: false };
      }
      const row = { ...prior, state: evidenceStates.WITHDRAWN };
      this.#store.appendUnitEvent(row, unitEvents.WITHDRAWN, prior, reason, stamp());
      return { release, unit, case: row.caseName, seal: row.seal,
        state: row.state, seq: prior.seq + 1, reason, created: true };
    });
  }

  replace(input) {
    const names = Object.keys(input);
    requireEvidence(names.every(name => ['release', 'unit', 'case', 'reason'].includes(name)),
      'invalid-input', '替换请求含有未知字段');
    requireEvidence(names.includes('case'), 'invalid-input', '证据替换缺少 case 字段');
    const { release, unit } = namedScope(input, 'unit', 'release');
    identifier(input.case, 'case name');
    const reason = optionalReason(input.reason);
    return this.#store.transaction(() => {
      const prior = this.#requireUnit(release, unit);
      const archive = this.#sealedArchive(input.case);
      requireEvidence(archive.release === release, 'release-mismatch',
        '替代案件属于另一个发行版本');
      requireEvidence(archive.case !== prior.caseName, 'same-evidence',
        '替代证据必须是另一份封存案件');
      const foreign = this.#store.evidenceForCase(archive.case);
      requireEvidence(!foreign, 'evidence-already-attributed',
        '替代封存已归属另一个业务单元，不能跨单元采信');
      this.#assertCaseUnattributed(archive.case, release, unit);
      const row = { release, unit, caseName: archive.case, seal: archive.seal,
        state: evidenceStates.ACTIVE };
      try {
        this.#store.appendUnitEvent(row, unitEvents.REPLACED, prior, reason, stamp());
      } catch (error) {
        if (constraintCode(error)) {
          throw new EvidenceError('evidence-already-attributed',
            '替代封存已归属另一个业务单元，不能跨单元采信');
        }
        throw error;
      }
      return {
        release, unit,
        case: row.caseName, seal: row.seal, state: row.state,
        priorCase: prior.caseName, priorSeal: prior.seal,
        priorState: prior.state, seq: prior.seq + 1, reason, created: true
      };
    });
  }

  approve(input) {
    fields(input, ['release', 'unit', 'approver'], '批准请求');
    const { release, unit } = namedScope(input, 'unit', 'release');
    identifier(input.approver, 'approver');
    return this.#store.transaction(() => {
      const evidence = this.#requireUnit(release, unit);
      const archive = this.#sealedArchive(evidence.caseName);
      if (archive.seal !== evidence.seal) {
        throw new EvidenceError('evidence-not-current',
          '办理时封存状态已变化，浏览时的合格判断不能计入本次批准');
      }
      requireEvidence(evidence.state === evidenceStates.ACTIVE, 'evidence-withdrawn',
        '当前证据已被采集方撤回，不能据此批准');
      requireEvidence(archive.verdict === 'eligible', 'evidence-blocked',
        '封存报告未通过策略判定，不能批准');
      const receipt = approvalReceipt({
        release, unit, caseName: evidence.caseName, seal: evidence.seal, approver: input.approver
      });
      const at = stamp();
      const created = this.#store.saveApproval({
        receipt, release, unit, caseName: evidence.caseName, seal: evidence.seal,
        trace: archive.trace, verdict: archive.verdict, approver: input.approver
      }, at);
      const stored = this.#store.approval(receipt);
      return { ...stored, created };
    });
  }

  publish(input) {
    fields(input, ['release', 'unit'], '发布请求');
    const { release, unit } = namedScope(input, 'unit', 'release');
    return this.#store.transaction(() => {
      const evidence = this.#requireUnit(release, unit);
      const archive = this.#sealedArchive(evidence.caseName);
      requireEvidence(archive.seal === evidence.seal, 'evidence-not-current',
        '单元证据在发布办理期间已更换');
      requireEvidence(evidence.state === evidenceStates.ACTIVE, 'evidence-withdrawn',
        '当前证据已撤回，不能发布该单元');
      const decision = approvalState(evidence,
        this.#store.approvalsForUnit(release, unit));
      requireEvidence(decision?.effective, 'no-effective-approval',
        '该单元没有针对当前封存的有效批准回执');
      const row = {
        release, unit, caseName: evidence.caseName, seal: evidence.seal,
        approvalReceipt: decision.receipt
      };
      const existing = this.#store.publishedUnit(release, unit);
      if (existing) {
        requireEvidence(existing.seal === row.seal && existing.caseName === row.caseName &&
          existing.approvalReceipt === row.approvalReceipt, 'unit-already-published',
          '单元已上线另一版证据；回滚范围请以回滚查询为准');
        return { ...existing, created: false };
      }
      this.#store.publishUnit(row, stamp());
      return { ...this.#store.publishedUnit(release, unit), created: true };
    });
  }

  units(release) {
    identifier(release, 'release');
    return this.#store.transaction(() => {
      const units = this.#store.unitsForRelease(release).map(evidence => {
        const archive = this.#sealedArchive(evidence.caseName);
        const approvals = this.#store.approvalsForUnit(release, evidence.unit);
        const decision = approvalState(evidence, approvals);
        const published = this.#store.publishedUnit(release, evidence.unit);
        return {
          unit: evidence.unit,
          case: evidence.caseName,
          seal: evidence.seal,
          trace: archive.trace,
          verdict: archive.verdict,
          evidenceState: evidence.state,
          seq: evidence.seq,
          approval: decision.effective
            ? { effective: true, receipt: decision.receipt }
            : { effective: false, reason: decision.reason },
          published: Boolean(published)
        };
      });
      return { release, units };
    }, 'read');
  }

  rollback(release) {
    identifier(release, 'release');
    return this.#store.transaction(() => {
      const live = [];
      const rollbacks = [];
      for (const published of this.#store.publishedForRelease(release)) {
        const evidence = this.#store.currentEvidence(release, published.unit);
        const base = {
          unit: published.unit,
          liveSeal: published.seal,
          liveCase: published.caseName,
          approvalReceipt: published.approvalReceipt
        };
        if (!evidence || evidence.state === evidenceStates.WITHDRAWN) {
          rollbacks.push({ ...base, reason: 'evidence-withdrawn',
            currentCase: evidence?.caseName ?? null, currentSeal: evidence?.seal ?? null,
            effectiveApproval: null });
          continue;
        }
        if (evidence.seal !== published.seal || evidence.caseName !== published.caseName) {
          const replacement = this.#store.approvalForSeal(
            release, published.unit, evidence.seal);
          rollbacks.push({
            ...base, reason: 'evidence-replaced',
            currentCase: evidence.caseName, currentSeal: evidence.seal,
            effectiveApproval: replacement?.receipt ?? null
          });
          continue;
        }
        const approvals = this.#store.approvalsForUnit(release, published.unit);
        const decision = approvalState(evidence, approvals);
        if (!decision?.effective) {
          rollbacks.push({ ...base, reason: decision?.reason ?? 'no-approval',
            currentCase: evidence.caseName, currentSeal: evidence.seal,
            effectiveApproval: null });
          continue;
        }
        live.push({ ...base, currentCase: evidence.caseName, currentSeal: evidence.seal,
          effectiveApproval: decision.receipt });
      }
      return { release, live, rollbacks };
    }, 'read');
  }

  lineage(input) {
    const { release, unit } = namedScope(input, 'unit', 'release');
    return this.#store.transaction(() => {
      this.#requireUnit(release, unit);
      const events = this.#store.unitEvents(release, unit).map(event => {
        const archive = this.#sealedArchive(event.caseName);
        return {
          seq: event.seq,
          event: event.event,
          case: event.caseName,
          seal: event.seal,
          trace: archive.trace,
          verdict: archive.verdict,
          priorCase: event.priorCase,
          priorSeal: event.priorSeal,
          reason: event.reason,
          at: event.at
        };
      });
      const approvals = this.#store.approvalsForUnit(release, unit).map(row => ({
        receipt: row.receipt,
        case: row.caseName,
        seal: row.seal,
        trace: row.trace,
        verdict: row.verdict,
        approver: row.approver,
        at: row.createdAt
      }));
      const published = this.#store.publishedUnit(release, unit);
      return {
        release,
        unit,
        events,
        approvals,
        published: published ? {
          case: published.caseName,
          seal: published.seal,
          approvalReceipt: published.approvalReceipt,
          at: published.publishedAt
        } : null
      };
    }, 'read');
  }
}
