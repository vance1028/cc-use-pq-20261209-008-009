import { integer, requireEvidence } from '../checks.mjs';
import { decodePacket, maxSequence } from './wire.mjs';

function belongs(range, seq) {
  return range.first <= seq && seq <= range.last;
}

function sourceOf(report, seq) {
  const source = report.packets.find(packet => belongs(packet, seq));
  requireEvidence(source?.state === 'replayed', 'archive-mismatch',
    '报告事件缺少已回放的来源分片');
  return source.checksum;
}

function relatedCalls(report, seq) {
  return report.replay.calls.filter(row =>
    row.start === seq || row.end === seq || row.mapSeq === seq
  ).map(row => ({
    ...row,
    entryPacket: sourceOf(report, row.start),
    endPacket: sourceOf(report, row.end),
    mapPacket: row.mapSeq === null ? null : sourceOf(report, row.mapSeq)
  }));
}

function classifyMissing(report, seq) {
  if (report.terminal && seq > report.through) {
    return 'after-terminal';
  }
  requireEvidence(seq > report.through, 'archive-mismatch',
    '已回放序号缺少入账分片');
  const furthest = report.packets.at(-1)?.last ?? 0;
  return seq > furthest ? 'not-received' : 'missing';
}

function locateRecord(records, seq) {
  let start = 0;
  let end = records.length;
  while (start < end) {
    const middle = Math.floor((start + end) / 2);
    if (records[middle].seq <= seq) {
      start = middle + 1;
    } else {
      end = middle;
    }
  }
  return records[start - 1];
}

export function evidenceAt(report, digest, sequence, loadBytes) {
  const seq = integer(sequence, '证据序号', 1, maxSequence);
  const header = report.packets.find(row => belongs(row, seq));
  const base = { case: report.case, seq, seal: digest };
  if (!header) {
    return { ...base, state: classifyMissing(report, seq), packet: null };
  }
  const bytes = loadBytes(header.first);
  requireEvidence(bytes, 'archive-mismatch', '无法读取证据分片');
  const packet = decodePacket(bytes);
  requireEvidence(packet.trace === report.trace && packet.checksum === header.checksum &&
    packet.first === header.first && packet.last === header.last &&
    packet.events.length === header.records && bytes.length === header.size,
  'archive-mismatch', '证据分片与报告不一致');

  const record = locateRecord(packet.events, seq);
  requireEvidence(record && (record.seq === seq || record.type === 'loss' && seq <= record.through),
    'archive-mismatch', '证据分片中找不到该序号');
  if (header.state === 'pending') {
    return {
      ...base, state: 'pending', packet: packet.checksum, record, calls: [], issues: []
    };
  }
  return {
    ...base,
    state: record.type === 'loss' ? 'declared-lost' : 'replayed',
    packet: packet.checksum,
    record,
    calls: relatedCalls(report, seq),
    issues: report.replay.issues.filter(issue => issue.seq === seq)
  };
}
