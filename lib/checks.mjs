import { createHash } from 'node:crypto';

export class EvidenceError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'EvidenceError';
    this.code = code;
  }
}

export function requireEvidence(condition, code, message) {
  if (!condition) {
    throw new EvidenceError(code, message);
  }
}

export function fields(value, names, location) {
  requireEvidence(value && typeof value === 'object' && !Array.isArray(value),
    'invalid-input', `${location} must be an object`);
  const required = new Set(names);
  for (const key of Object.keys(value)) {
    requireEvidence(required.delete(key), 'invalid-input', `${location} has unexpected field ${key}`);
  }
  requireEvidence(required.size === 0, 'invalid-input',
    `${location} is missing ${[...required].join(', ')}`);
  return value;
}

export function list(value, location, limit) {
  requireEvidence(Array.isArray(value) && value.length <= limit, 'invalid-input',
    `${location} must be an array with at most ${limit} items`);
  return value;
}

export function identifier(value, location) {
  requireEvidence(typeof value === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/.test(value),
    'invalid-input', `${location} must be a bounded identifier`);
  return value;
}

export function hexId(value, location, digits = 32) {
  requireEvidence(typeof value === 'string' && value.length === digits && /^[0-9a-f]+$/.test(value),
    'invalid-input', `${location} must have ${digits} lowercase hexadecimal digits`);
  return value;
}

export function integer(value, location, minimum, maximum) {
  requireEvidence(Number.isSafeInteger(value) && value >= minimum && value <= maximum,
    'invalid-input', `${location} must be an integer in [${minimum}, ${maximum}]`);
  return value;
}

export const addressLimit = 1n << 64n;

export function address(value, location) {
  requireEvidence(typeof value === 'string' && /^0x[0-9a-f]{1,16}$/.test(value),
    'invalid-input', `${location} must be an unsigned hexadecimal address`);
  return BigInt(value);
}

export function formatAddress(value) {
  return `0x${value.toString(16)}`;
}

export function compareKey(a, b) {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

export function digest(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

export function sealObject(value) {
  return digest(JSON.stringify(value));
}

export function unique(map, key, location) {
  requireEvidence(!map.has(key), 'invalid-input', `${location} repeats ${key}`);
}
