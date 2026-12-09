import { timingSafeEqual } from 'node:crypto';
import {
  address, digest, fields, formatAddress, hexId, integer, list, requireEvidence
} from '../checks.mjs';

const magic = Buffer.from('BRL1');
const headerLength = 40;
const recordHeader = 8;
const footerLength = 32;
const version = 1;
export const maxPacketBytes = 1024 * 1024;
export const maxSequence = 0xffffffff;

const definitions = [
  [1, 'start', [['pid', 'u32'], ['generation', 'u32']]],
  [2, 'stop', [['pid', 'u32'], ['generation', 'u32']]],
  [3, 'map', [
    ['pid', 'u32'], ['generation', 'u32'], ['base', 'u64'], ['size', 'u64'],
    ['offset', 'u64'], ['image', 'hex16']
  ]],
  [4, 'unmap', [['pid', 'u32'], ['generation', 'u32'], ['base', 'u64']]],
  [5, 'enter', [
    ['pid', 'u32'], ['generation', 'u32'], ['thread', 'u32'], ['pc', 'u64']
  ]],
  [6, 'leave', [
    ['pid', 'u32'], ['generation', 'u32'], ['thread', 'u32'], ['pc', 'u64'], ['outcome', 'outcome']
  ]],
  [7, 'loss', [['through', 'u32']]],
  [8, 'end', []]
];

const lengths = { u32: 4, u64: 8, hex16: 16, outcome: 1 };
const outcomes = ['ok', 'error', 'cancelled'];
const byCode = new Map();
const byName = new Map();
for (const [code, type, layout] of definitions) {
  const bytes = layout.reduce((total, [, kind]) => total + lengths[kind], 0);
  const definition = { code, type, bytes, layout };
  byCode.set(code, definition);
  byName.set(type, definition);
}

function wire(condition, message) {
  requireEvidence(condition, 'invalid-packet', message);
}

function decodeValue(bytes, cursor, kind) {
  switch (kind) {
    case 'u32': return bytes.readUInt32LE(cursor);
    case 'u64': return formatAddress(bytes.readBigUInt64LE(cursor));
    case 'hex16': return bytes.toString('hex', cursor, cursor + 16);
    case 'outcome': {
      const value = outcomes[bytes[cursor]];
      wire(value !== undefined, 'Unknown call outcome');
      return value;
    }
    default: throw new Error(`Unknown field kind ${kind}`);
  }
}

function encodeValue(bytes, cursor, kind, key, value) {
  switch (kind) {
    case 'u32':
      bytes.writeUInt32LE(integer(value, key, 0, maxSequence), cursor);
      break;
    case 'u64':
      bytes.writeBigUInt64LE(address(value, key), cursor);
      break;
    case 'hex16':
      Buffer.from(hexId(value, key), 'hex').copy(bytes, cursor);
      break;
    case 'outcome': {
      const code = outcomes.indexOf(value);
      wire(code >= 0, 'Unknown call outcome');
      bytes[cursor] = code;
      break;
    }
    default: throw new Error(`Unknown field kind ${kind}`);
  }
}

function validateEvent(event) {
  wire(event.seq > 0, 'Record sequences start at one');
  if ('pid' in event) {
    wire(event.pid > 0 && event.generation > 0, 'Process identity must be positive');
  }
  if ('thread' in event) {
    wire(event.thread > 0, 'Thread identifier must be positive');
  }
  if (event.type === 'loss') {
    wire(event.through >= event.seq, 'Loss range is reversed');
  }
  return event.type === 'loss' ? event.through : event.seq;
}

function decodeRecord(bytes, cursor, stop) {
  wire(cursor + recordHeader <= stop, 'Truncated record header');
  const seq = bytes.readUInt32LE(cursor);
  const definition = byCode.get(bytes[cursor + 4]);
  wire(definition && bytes[cursor + 5] === 0, 'Unknown record or flags');
  const size = bytes.readUInt16LE(cursor + 6);
  wire(size === definition.bytes && cursor + recordHeader + size <= stop, 'Invalid record length');
  const event = { seq, type: definition.type };
  let offset = cursor + recordHeader;
  for (const [key, kind] of definition.layout) {
    event[key] = decodeValue(bytes, offset, kind);
    offset += lengths[kind];
  }
  return { event, cursor: offset, through: validateEvent(event) };
}

export function decodePacket(input) {
  wire(input instanceof Uint8Array, 'Packet must contain bytes');
  const bytes = Buffer.from(input.buffer, input.byteOffset, input.byteLength);
  wire(bytes.length >= headerLength + footerLength && bytes.length <= maxPacketBytes,
    'Packet size is outside protocol limits');
  wire(bytes.subarray(0, 4).equals(magic) && bytes[4] === version, 'Unsupported trace format');
  wire(bytes[5] === 0 && bytes.readUInt16LE(6) === headerLength, 'Invalid packet flags or header length');
  const trace = bytes.toString('hex', 8, 24);
  const first = bytes.readUInt32LE(24);
  const last = bytes.readUInt32LE(28);
  const count = bytes.readUInt32LE(32);
  const length = bytes.readUInt32LE(36);
  const stop = headerLength + length;
  wire(count > 0 && count <= length / recordHeader && first > 0 && first <= last,
    'Invalid packet sequence range or record count');
  wire(stop + footerLength === bytes.length, 'Packet payload length does not match file');
  const checksum = digest(bytes.subarray(0, stop));
  wire(timingSafeEqual(bytes.subarray(stop), Buffer.from(checksum, 'hex')), 'Packet checksum mismatch');

  const events = [];
  let cursor = headerLength;
  let next = first;
  for (let index = 0; index < count; index += 1) {
    const record = decodeRecord(bytes, cursor, stop);
    wire(record.event.seq === next, 'Non-contiguous records within packet');
    wire(record.event.type !== 'end' || index === count - 1, 'End must be the last record');
    next = record.through + 1;
    cursor = record.cursor;
    events.push(record.event);
  }
  wire(cursor === stop && next - 1 === last, 'Packet contents do not match declared range');
  return { trace, first, last, events, checksum, terminal: events.at(-1).type === 'end' };
}

export function encodePacket(trace, events) {
  hexId(trace, 'trace');
  list(events, 'records', Math.floor((maxPacketBytes - headerLength - footerLength) / recordHeader));
  wire(events.length > 0, 'A packet needs at least one record');
  let next = events[0]?.seq;
  let length = 0;
  const records = [];
  for (const [index, event] of events.entries()) {
    const definition = byName.get(event?.type);
    wire(definition, 'Unknown record type');
    fields(event, ['seq', 'type', ...definition.layout.map(([key]) => key)], 'record');
    integer(event.seq, 'sequence', 1, maxSequence);
    wire(event.seq === next, 'Non-contiguous records within packet');
    wire(event.type !== 'end' || index === events.length - 1, 'End must be the last record');
    const record = Buffer.alloc(recordHeader + definition.bytes);
    record.writeUInt32LE(event.seq, 0);
    record[4] = definition.code;
    record.writeUInt16LE(definition.bytes, 6);
    let cursor = recordHeader;
    for (const [key, kind] of definition.layout) {
      encodeValue(record, cursor, kind, key, event[key]);
      cursor += lengths[kind];
    }
    next = validateEvent(event) + 1;
    length += record.length;
    wire(headerLength + length + footerLength <= maxPacketBytes, 'Packet exceeds size limit');
    records.push(record);
  }
  const header = Buffer.alloc(headerLength);
  magic.copy(header);
  header[4] = version;
  header.writeUInt16LE(headerLength, 6);
  Buffer.from(trace, 'hex').copy(header, 8);
  header.writeUInt32LE(events[0].seq, 24);
  header.writeUInt32LE(next - 1, 28);
  header.writeUInt32LE(records.length, 32);
  header.writeUInt32LE(length, 36);
  const bytes = Buffer.concat([header, ...records]);
  return Buffer.concat([bytes, Buffer.from(digest(bytes), 'hex')]);
}
