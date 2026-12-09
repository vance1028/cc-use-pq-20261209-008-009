import { requireEvidence } from '../checks.mjs';
import { AddressSpace } from './address-space.mjs';
import { CallLedger } from './call-ledger.mjs';

export function orderedPrefix(packets) {
  const ordered = [...packets].sort((a, b) => a.first - b.first);
  let through = 0;
  let terminal = false;
  const ready = [];
  const waiting = [];
  for (const packet of ordered) {
    if (!terminal && packet.first === through + 1) {
      through = packet.last;
      terminal = packet.terminal;
      ready.push(packet);
    } else {
      waiting.push(packet);
    }
  }
  return {
    through,
    terminal,
    ready,
    waiting,
    missing: waiting.length ? { first: through + 1, last: waiting[0].first - 1 } : null
  };
}

export class Timeline {
  #catalog;
  #spaces = new AddressSpace();
  #calls = new CallLedger();
  #issues = [];
  #losses = [];
  #through = 0;
  #complete = false;
  #context;

  constructor(catalog) {
    this.#catalog = catalog;
  }

  #issue(event, code, extra = {}) {
    if (code) {
      this.#issues.push({
        seq: event.seq,
        packet: this.#context,
        kind: event.type,
        code,
        process: event.pid ? `${event.pid}/${event.generation}` : null,
        ...extra
      });
    }
  }

  #stop(event) {
    const process = this.#spaces.get(event);
    const error = this.#spaces.stop(event);
    this.#issue(event, error);
    if (process) {
      const count = this.#calls.stop(process.key, event.seq, 'process-stopped');
      if (count) {
        this.#issue(event, 'stopped-with-open-calls', { count });
      }
    }
  }

  #unmap(event) {
    const result = this.#spaces.unmap(event);
    if (result.error) {
      this.#issue(event, result.error);
      return;
    }
    const count = this.#calls.revokeMapping(result.process, result.mapSeq, event.seq);
    if (count) {
      this.#issue(event, 'unloaded-with-open-calls', { count });
    }
  }

  #call(event) {
    const location = this.#spaces.resolve(event, this.#catalog);
    if (location.kind !== 'symbol') {
      this.#issue(event, location.kind, {
        pc: event.pc, image: location.image ?? null, mapping: location.mapSeq
      });
    }
    const code = event.type === 'enter'
      ? this.#calls.enter(event, location)
      : this.#calls.leave(event, location);
    this.#issue(event, code, { pc: event.pc });
  }

  #loss(event) {
    this.#losses.push({ first: event.seq, last: event.through, packet: this.#context });
    this.#calls.reset(event.seq, 'records-lost');
    this.#spaces.invalidate();
  }

  #end(event) {
    const processes = this.#spaces.activeKeys();
    if (processes.length) {
      this.#issue(event, 'trace-ended-with-live-processes', { processes, pending: this.#calls.pending });
    }
    this.#calls.reset(event.seq, 'trace-ended');
    this.#complete = true;
  }

  #consume(event) {
    switch (event.type) {
      case 'start': this.#issue(event, this.#spaces.start(event)); break;
      case 'stop': this.#stop(event); break;
      case 'map': this.#issue(event, this.#spaces.map(event, this.#catalog)); break;
      case 'unmap': this.#unmap(event); break;
      case 'enter':
      case 'leave': this.#call(event); break;
      case 'loss': this.#loss(event); break;
      case 'end': this.#end(event); break;
      default: throw new Error(`Unexpected event ${event.type}`);
    }
    this.#through = event.type === 'loss' ? event.through : event.seq;
  }

  consume(packet) {
    requireEvidence(!this.#complete && packet.first === this.#through + 1,
      'replay-order', 'Playback accepts only the contiguous prefix through the terminal record');
    this.#context = packet.checksum;
    for (const event of packet.events) {
      this.#consume(event);
    }
  }

  result() {
    return {
      through: this.#through,
      terminal: this.#complete,
      liveProcesses: this.#spaces.activeKeys(),
      pendingCalls: this.#calls.pending,
      losses: structuredClone(this.#losses),
      issues: structuredClone(this.#issues),
      calls: this.#calls.rows()
    };
  }
}
