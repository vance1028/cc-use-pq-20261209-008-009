import { Catalog } from '../catalog/registry.mjs';
import { fields, hexId, identifier, requireEvidence, sealObject } from '../checks.mjs';
import { compareReleases } from '../release/comparison.mjs';
import { assess, Policy } from '../release/gate.mjs';
import { orderedPrefix, Timeline } from '../replay/timeline.mjs';
import { evidenceAt } from '../trace/evidence.mjs';
import { decodePacket, maxPacketBytes } from '../trace/wire.mjs';

export const caseLimits = Object.freeze({
  packets: 512,
  records: 80000,
  bytes: 8 * 1024 * 1024
});

function sameCase(prior, next) {
  return prior.trace === next.trace && prior.release === next.release &&
    prior.catalog === next.catalog && prior.policyDigest === next.policyDigest && prior.policy === next.policy;
}

function covers(a, b) {
  return a.first <= b.last && b.first <= a.last;
}

function assertNewPacket(headers, packet, size) {
  requireEvidence(!headers.some(row => covers(row, packet)), 'packet-overlap',
    'An admitted packet already owns part of this range');
  const terminal = headers.find(row => row.terminal);
  requireEvidence(!terminal || packet.last < terminal.first, 'after-end',
    'Packet is beyond the admitted terminal range');
  requireEvidence(!packet.terminal || headers.every(row => row.last < packet.first), 'early-end',
    'Terminal packet would exclude already admitted evidence');
  requireEvidence(headers.length < caseLimits.packets, 'case-capacity', 'Packet quota reached');
  let records = packet.events.length;
  let bytes = size;
  for (const header of headers) {
    records += header.records;
    bytes += header.size;
  }
  requireEvidence(records <= caseLimits.records && bytes <= caseLimits.bytes, 'case-capacity',
    'Packet would exceed case record or byte quota');
}

function receipt(name, status, packet, headers) {
  const prefix = orderedPrefix(headers);
  return {
    name,
    status,
    packet: packet.checksum,
    range: { first: packet.first, last: packet.last },
    through: prefix.through,
    pendingPackets: prefix.waiting.length,
    missing: prefix.missing,
    complete: prefix.terminal
  };
}

function verifyPacket(header, packet, bytes, trace) {
  requireEvidence(packet.trace === trace &&
    packet.first === header.first && packet.last === header.last &&
    packet.checksum === header.checksum && packet.terminal === header.terminal &&
    packet.events.length === header.records && bytes.length === header.size,
  'archive-mismatch', 'Stored packet does not match its receipt');
}

export class Casebook {
  #store;

  constructor(store) {
    this.#store = store;
  }

  registerCatalog(input) {
    const catalog = new Catalog(input);
    const created = this.#store.transaction(
      () => this.#store.saveCatalog(catalog.digest, JSON.stringify(catalog.snapshot())));
    return { digest: catalog.digest, created, images: catalog.snapshot().images.length };
  }

  open(name, input) {
    identifier(name, 'case name');
    fields(input, ['trace', 'release', 'catalog', 'policy'], 'case configuration');
    const trace = hexId(input.trace, 'trace');
    const release = identifier(input.release, 'release');
    const catalog = hexId(input.catalog, 'catalog digest', 64);
    const policy = new Policy(input.policy);
    const data = {
      name, trace, release, catalog, policyDigest: policy.digest, policy: JSON.stringify(policy.snapshot())
    };
    return this.#store.transaction(() => {
      const prior = this.#store.case(name);
      if (prior) {
        requireEvidence(sameCase(prior, data), 'case-conflict', 'Case scope is already frozen');
        return { name, trace, release, catalog, policy: policy.digest, created: false };
      }
      requireEvidence(this.#store.catalog(catalog), 'catalog-not-found', 'Register the exact catalog first');
      requireEvidence(!this.#store.caseUsingTrace(trace), 'trace-in-use', 'Trace is already assigned to a case');
      this.#store.saveCase(data);
      return { name, trace, release, catalog, policy: policy.digest, created: true };
    });
  }

  #case(name) {
    identifier(name, 'case name');
    const entry = this.#store.case(name);
    requireEvidence(entry, 'case-not-found', `Unknown case ${name}`);
    return entry;
  }

  admit(name, input) {
    requireEvidence(input instanceof Uint8Array && input.byteLength <= maxPacketBytes,
      'invalid-packet', '追踪分片必须是大小符合协议上限的字节数组');
    const bytes = Buffer.from(input);
    const packet = decodePacket(bytes);
    return this.#store.transaction(() => {
      const entry = this.#case(name);
      const headers = this.#store.metadata(name);
      requireEvidence(entry.trace === packet.trace, 'wrong-trace', 'Packet belongs to a different trace');
      const prior = headers.find(row => row.first === packet.first && row.last === packet.last);
      if (prior?.checksum === packet.checksum) {
        const stored = this.#store.packet(name, prior.first);
        requireEvidence(stored && Buffer.from(stored).equals(bytes), 'archive-mismatch',
          'Admitted receipt differs from the retry bytes');
        return receipt(name, 'duplicate', packet, headers);
      }
      requireEvidence(!this.#store.seal(name), 'case-sealed', 'Case is immutable after sealing');
      assertNewPacket(headers, packet, bytes.length);
      this.#store.savePacket(name, packet, bytes);
      return receipt(name, 'admitted', packet, this.#store.metadata(name));
    });
  }

  #reconstruct(entry) {
    const catalog = new Catalog(JSON.parse(this.#store.catalog(entry.catalog)));
    const policy = new Policy(JSON.parse(entry.policy));
    requireEvidence(catalog.digest === entry.catalog && policy.digest === entry.policyDigest,
      'archive-mismatch', 'Frozen catalog or policy no longer matches the case');
    const headers = this.#store.metadata(entry.name);
    const prefix = orderedPrefix(headers);
    const timeline = new Timeline(catalog);
    const packets = [];
    const pending = new Set(prefix.waiting.map(row => row.first));
    for (const header of headers) {
      const bytes = this.#store.packet(entry.name, header.first);
      requireEvidence(bytes, 'archive-mismatch', 'Stored packet bytes are missing');
      const packet = decodePacket(bytes);
      verifyPacket(header, packet, bytes, entry.trace);
      const waiting = pending.has(header.first);
      if (!waiting) {
        timeline.consume(packet);
      }
      packets.push({ ...header, state: waiting ? 'pending' : 'replayed' });
    }
    const replay = timeline.result();
    const { verdict, ...assessment } = assess(policy, replay);
    return {
      version: 1,
      case: entry.name,
      trace: entry.trace,
      release: entry.release,
      catalog: entry.catalog,
      policy: entry.policyDigest,
      through: prefix.through,
      terminal: prefix.terminal,
      missing: prefix.missing,
      packets,
      replay,
      assessment: { verdict: 'provisional', ...assessment },
      finalVerdict: verdict,
      hasPending: pending.size > 0
    };
  }

  #computeSeal(report) {
    const { finalVerdict, hasPending, ...publicReport } = report;
    requireEvidence(report.terminal && !hasPending, 'incomplete-case',
      'Sealing requires a contiguous trace with its terminal record');
    publicReport.assessment.verdict = finalVerdict;
    const digest = sealObject(publicReport);
    return { digest, report: publicReport };
  }

  #readSeal(stored) {
    const report = JSON.parse(stored.report);
    requireEvidence(sealObject(report) === stored.digest, 'archive-mismatch',
      'Stored report does not match its seal digest');
    return { digest: stored.digest, report };
  }

  inspect(name) {
    return this.#store.transaction(() => this.inspectWithinTransaction(name), 'read');
  }

  inspectWithinTransaction(name) {
    const entry = this.#case(name);
    const stored = this.#store.seal(name);
    if (stored) {
      return { state: 'sealed', ...this.#readSeal(stored) };
    }
    const { finalVerdict, hasPending, ...report } = this.#reconstruct(entry);
    return { state: 'open', digest: null, report };
  }

  at(name, sequence) {
    return this.#store.transaction(() => {
      const entry = this.#case(name);
      const stored = this.#store.seal(name);
      const archive = stored ? this.#readSeal(stored) : { report: this.#reconstruct(entry), digest: null };
      return evidenceAt(archive.report, archive.digest, sequence, first => this.#store.packet(name, first));
    }, 'read');
  }

  seal(name) {
    return this.#store.transaction(() => {
      const entry = this.#case(name);
      const stored = this.#store.seal(name);
      if (stored) {
        return { state: 'sealed', created: false, ...this.#readSeal(stored) };
      }
      const result = this.#computeSeal(this.#reconstruct(entry));
      this.#store.saveSeal(name, result.digest, JSON.stringify(result.report));
      return { state: 'sealed', created: true, ...result };
    });
  }

  verify(name) {
    return this.#store.transaction(() => {
      const entry = this.#case(name);
      const stored = this.#store.seal(name);
      requireEvidence(stored, 'case-open', 'Verification requires a seal');
      const frozen = this.#readSeal(stored);
      const current = this.#computeSeal(this.#reconstruct(entry));
      requireEvidence(current.digest === frozen.digest, 'archive-mismatch',
        'Current packet replay does not match the stored seal');
      return { case: name, digest: current.digest, verdict: current.report.assessment.verdict, verified: true };
    }, 'read');
  }

  bundle(name) {
    return this.#store.transaction(() => {
      const entry = this.#case(name);
      const stored = this.#store.seal(name);
      requireEvidence(stored, 'case-open', '生成可移交档案前需封存案件');
      const frozen = this.#readSeal(stored);
      const reconstructed = this.#computeSeal(this.#reconstruct(entry));
      requireEvidence(reconstructed.digest === frozen.digest, 'archive-mismatch',
        '生成档案时重放结果与封存摘要不符');
      return {
        version: 1,
        seal: frozen.digest,
        case: entry.name,
        configuration: {
          trace: entry.trace,
          release: entry.release,
          catalog: entry.catalog,
          policy: JSON.parse(entry.policy)
        },
        catalog: JSON.parse(this.#store.catalog(entry.catalog)),
        packets: reconstructed.report.packets.map(part =>
          Buffer.from(this.#store.packet(entry.name, part.first)).toString('base64'))
      };
    }, 'read');
  }

  compare(baseline, candidate) {
    return this.#store.transaction(() => {
      this.#case(baseline);
      this.#case(candidate);
      const left = this.#store.seal(baseline);
      const right = this.#store.seal(candidate);
      requireEvidence(left && right, 'case-open', '差异比较需要两份封存报告');
      return compareReleases(this.#readSeal(left), this.#readSeal(right));
    }, 'read');
  }

  release(release) {
    identifier(release, 'release');
    return this.#store.transaction(() => {
      const cases = this.#store.casesForRelease(release).map(entry => {
        const archive = entry.seal ? this.#readSeal(this.#store.seal(entry.name)) : null;
        return {
          ...entry,
          state: archive ? 'sealed' : 'open',
          verdict: archive?.report.assessment.verdict ?? 'provisional'
        };
      });
      return { release, cases };
    }, 'read');
  }
}
