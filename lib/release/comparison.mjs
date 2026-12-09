import { compareKey, requireEvidence } from '../checks.mjs';

function difference(left, right) {
  return {
    accepted: right.accepted - left.accepted,
    fallback: right.fallback - left.fallback,
    errors: right.errors - left.errors,
    cancelled: right.cancelled - left.cancelled,
    abandoned: right.abandoned - left.abandoned
  };
}

function compareOperation(name, left, right, comparability) {
  if (!left || !right) {
    return { name, state: 'missing-operation', baseline: left ?? null, candidate: right ?? null };
  }
  if (comparability.length) {
    return { name, state: 'different-evidence-scope', baseline: left, candidate: right };
  }
  return {
    name,
    state: 'comparable',
    change: difference(left, right),
    baselineReasons: left.reasons,
    candidateReasons: right.reasons
  };
}

export function compareReleases(baseline, candidate) {
  const first = baseline.report;
  const second = candidate.report;
  requireEvidence(first.case !== second.case && first.trace !== second.trace, 'same-evidence',
    '比较需要两个具有不同运行追踪的封存案件');
  const constraints = [];
  if (first.policy !== second.policy) {
    constraints.push('different-policy');
  }
  if (first.replay.losses.length || second.replay.losses.length ||
      first.replay.issues.length || second.replay.issues.length) {
    constraints.push('incomplete-attribution');
  }
  const firstOps = new Map(first.assessment.operations.map(row => [row.name, row]));
  const secondOps = new Map(second.assessment.operations.map(row => [row.name, row]));
  const names = [...new Set([...firstOps.keys(), ...secondOps.keys()])].sort(compareKey);
  const operations = [];
  for (const name of names) {
    operations.push(compareOperation(name, firstOps.get(name), secondOps.get(name), constraints));
  }
  const key = archive => ({
    case: archive.report.case,
    release: archive.report.release,
    catalog: archive.report.catalog,
    policy: archive.report.policy,
    digest: archive.digest,
    verdict: archive.report.assessment.verdict
  });
  return {
    baseline: key(baseline),
    candidate: key(candidate),
    comparable: constraints.length === 0,
    constraints,
    operations
  };
}
