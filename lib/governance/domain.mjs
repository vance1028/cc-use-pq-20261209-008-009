import { identifier, requireEvidence, sealObject } from '../checks.mjs';

export const evidenceStates = Object.freeze({ ACTIVE: 'active', WITHDRAWN: 'withdrawn' });
export const unitEvents = Object.freeze({
  BOUND: 'bound', REPLACED: 'replaced', WITHDRAWN: 'withdrawn'
});
const maxReasonLength = 256;

export function stamp() {
  return new Date().toISOString();
}

export function namedScope(input, unitLocation, releaseLocation) {
  requireEvidence(input && typeof input === 'object' && !Array.isArray(input),
    'invalid-input', '单元范围必须是对象');
  return {
    release: identifier(input.release, releaseLocation),
    unit: identifier(input.unit, unitLocation)
  };
}

export function optionalReason(reason) {
  if (reason === undefined || reason === null) {
    return null;
  }
  requireEvidence(typeof reason === 'string' && reason.trim().length > 0 &&
    reason.length <= maxReasonLength, 'invalid-input',
    `原因必须是 1 至 ${maxReasonLength} 个字符的非空字符串`);
  return reason;
}

export function approvalReceipt({ release, unit, caseName, seal, approver }) {
  return sealObject({ release, unit, caseName, seal, approver });
}

export function approvalState(evidence, approvals) {
  if (!evidence) {
    return null;
  }
  const matching = approvals.filter(row => row.seal === evidence.seal && row.caseName === evidence.caseName);
  if (!matching.length) {
    return { effective: false, reason: evidence.state === evidenceStates.WITHDRAWN
      ? 'evidence-withdrawn' : 'no-approval' };
  }
  if (evidence.state === evidenceStates.WITHDRAWN) {
    return { effective: false, reason: 'evidence-withdrawn' };
  }
  const latest = matching.at(-1);
  return { effective: true, receipt: latest.receipt };
}
