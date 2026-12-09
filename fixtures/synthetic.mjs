import { createHash } from 'node:crypto';
import { encodePacket } from '../lib/trace/wire.mjs';
import { Catalog } from '../lib/catalog/registry.mjs';

export const legacy = 'a'.repeat(32);
export const modern = 'b'.repeat(32);
export const trace = '1'.repeat(32);
export const pc = '0xdeadbeef01000010';
export const base = '0xdeadbeef01000000';

export const catalog = {
  version: 1,
  images: [
    {
      id: legacy, name: 'classic-provider', size: '0x100',
      symbols: [
        { name: 'classicSign', begin: '0x10', end: '0x30', operation: 'sign', mode: 'legacy' },
        { name: 'classicVerify', begin: '0x40', end: '0x60', operation: 'verify', mode: 'legacy' }
      ]
    },
    {
      id: modern, name: 'migration-provider', size: '0x100',
      symbols: [
        { name: 'migrationSign', begin: '0x10', end: '0x30', operation: 'sign', mode: 'pqc' },
        { name: 'migrationVerify', begin: '0x40', end: '0x60', operation: 'verify', mode: 'hybrid' },
        { name: 'housekeeping', begin: '0x70', end: '0x80', operation: null, mode: null }
      ]
    }
  ]
};

export const policy = {
  version: 1, name: 'candidate-policy',
  operations: [
    { name: 'sign', acceptedModes: ['hybrid', 'pqc'], minimum: 1, maxFallback: 1, maxErrors: 0 }
  ]
};

export function configuration(id = trace, rules = policy) {
  return {
    trace: id, release: 'candidate-14', catalog: new Catalog(catalog).digest, policy: rules
  };
}

export function processRecord(seq, type, other = {}) {
  return { seq, type, pid: 21, generation: 1, ...other };
}

export function begin(seq = 1, other = {}) {
  return processRecord(seq, 'start', other);
}

export function stop(seq, other = {}) {
  return processRecord(seq, 'stop', other);
}

export function mapping(seq, image = modern, other = {}) {
  return processRecord(seq, 'map', { base, size: '0x100', offset: '0x0', image, ...other });
}

export function unmapping(seq, other = {}) {
  return processRecord(seq, 'unmap', { base, ...other });
}

export function enter(seq, other = {}) {
  return processRecord(seq, 'enter', { thread: 2, pc, ...other });
}

export function leave(seq, other = {}) {
  return processRecord(seq, 'leave', { thread: 2, pc, outcome: 'ok', ...other });
}

export function end(seq) {
  return { seq, type: 'end' };
}

export function migrationEvents(later = modern) {
  return [
    begin(), mapping(2, legacy), enter(3), leave(4), unmapping(5),
    mapping(6, later), enter(7), leave(8), stop(9), end(10)
  ];
}

export function demoPackets() {
  const release = migrationEvents();
  const fallback = migrationEvents(legacy);
  const lost = [
    begin(), mapping(2), enter(3), { type: 'loss', seq: 4, through: 6 },
    leave(7), begin(8, { generation: 2 }), mapping(9, modern, { generation: 2 }),
    enter(10, { generation: 2 }), leave(11, { generation: 2 }), stop(12, { generation: 2 }), end(13)
  ];
  const cases = [
    ['migration', trace, release, 5],
    ['fallback', '2'.repeat(32), fallback, 5],
    ['loss', '3'.repeat(32), lost, 4]
  ];
  return cases.map(([name, id, events, split]) => ({
    name,
    config: configuration(id),
    parts: [encodePacket(id, events.slice(0, split)), encodePacket(id, events.slice(split))]
  }));
}

export function recalculateChecksum(bytes) {
  const stop = bytes.length - 32;
  createHash('sha256').update(bytes.subarray(0, stop)).digest().copy(bytes, stop);
  return bytes;
}

export function governanceCase(name, id, version = 'candidate-14', events = migrationEvents()) {
  return {
    name,
    config: {
      trace: id,
      release: version,
      catalog: new Catalog(catalog).digest,
      policy
    },
    packet: encodePacket(id, events)
  };
}
