import { modes } from '../catalog/registry.mjs';
import {
  compareKey, fields, identifier, integer, list, requireEvidence, sealObject, unique
} from '../checks.mjs';

const maxOperations = 128;
const maxSampleCount = 100000;

export class Policy {
  #rules = new Map();
  #snapshot;
  #digest;

  constructor(input) {
    fields(input, ['version', 'name', 'operations'], 'policy');
    requireEvidence(input.version === 1, 'invalid-input', 'Unsupported policy version');
    identifier(input.name, 'policy.name');
    const operations = list(input.operations, 'policy.operations', maxOperations);
    requireEvidence(operations.length > 0, 'invalid-input', 'Policy needs an operation');
    for (const value of operations) {
      fields(value, ['name', 'acceptedModes', 'minimum', 'maxFallback', 'maxErrors'], 'policy operation');
      const name = identifier(value.name, 'operation.name');
      unique(this.#rules, name, 'policy.operations');
      const acceptedModes = list(value.acceptedModes, 'operation.acceptedModes', modes.length);
      const accepted = modes.filter(mode => acceptedModes.includes(mode));
      requireEvidence(accepted.length > 0 && accepted.length === acceptedModes.length,
        'invalid-input', `Accepted modes for ${name} must be a unique nonempty set`);
      const minimum = integer(value.minimum, `${name}.minimum`, 1, maxSampleCount);
      const maxFallback = integer(value.maxFallback, `${name}.maxFallback`, 0, maxSampleCount);
      const maxErrors = integer(value.maxErrors, `${name}.maxErrors`, 0, maxSampleCount);
      this.#rules.set(name, { name, acceptedModes: accepted, minimum, maxFallback, maxErrors });
    }
    this.#snapshot = {
      version: 1, name: input.name,
      operations: [...this.#rules.values()].sort((a, b) => compareKey(a.name, b.name))
    };
    this.#digest = sealObject(this.#snapshot);
  }

  get digest() {
    return this.#digest;
  }

  snapshot() {
    return structuredClone(this.#snapshot);
  }
}

function createTally(rule) {
  return {
    name: rule.name,
    accepted: 0,
    fallback: 0,
    errors: 0,
    cancelled: 0,
    abandoned: 0,
    modes: { legacy: 0, hybrid: 0, pqc: 0 },
    evidence: []
  };
}

function addCall(tally, rule, call) {
  tally.evidence.push({
    start: call.start,
    end: call.end,
    mapping: call.mapSeq,
    process: call.process,
    thread: call.thread
  });
  if (call.status !== 'completed') {
    tally.abandoned += 1;
    return;
  }
  if (call.outcome === 'cancelled') {
    tally.cancelled += 1;
    return;
  }
  if (call.outcome === 'error') {
    tally.errors += 1;
    return;
  }
  if (rule.acceptedModes.includes(call.mode)) {
    tally.accepted += 1;
  } else {
    tally.fallback += 1;
  }
  tally.modes[call.mode] += 1;
}

function evaluateOperation(rule, tally) {
  const reasons = [];
  if (tally.accepted < rule.minimum) {
    reasons.push('insufficient-accepted-samples');
  }
  if (tally.fallback > rule.maxFallback) {
    reasons.push('fallback-budget-exceeded');
  }
  if (tally.errors > rule.maxErrors) {
    reasons.push('error-budget-exceeded');
  }
  return { ...tally, requirements: rule, reasons, meetsPolicy: reasons.length === 0 };
}

export function assess(policy, replay) {
  const { operations } = policy.snapshot();
  const rules = new Map(operations.map(rule => [rule.name, rule]));
  const tallies = new Map(operations.map(rule => [rule.name, createTally(rule)]));
  const outsidePolicy = new Set();
  for (const call of replay.calls) {
    if (!call.operation) {
      continue;
    }
    const rule = rules.get(call.operation);
    if (rule) {
      addCall(tallies.get(rule.name), rule, call);
    } else {
      outsidePolicy.add(call.operation);
    }
  }
  const integrity = [];
  if (replay.losses.length) {
    integrity.push('trace-loss');
  }
  if (replay.issues.length) {
    integrity.push('unresolved-trace-evidence');
  }
  const outcomes = operations.map(rule => evaluateOperation(rule, tallies.get(rule.name)));
  const wouldPass = integrity.length === 0 && outcomes.every(outcome => outcome.meetsPolicy);
  return {
    verdict: replay.terminal ? (wouldPass ? 'eligible' : 'blocked') : 'provisional',
    integrity,
    operations: outcomes,
    outsidePolicy: [...outsidePolicy].sort(compareKey)
  };
}
