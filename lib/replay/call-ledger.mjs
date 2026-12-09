const maxDepth = 256;

function attributionMatches(entry, exit) {
  if (entry.kind !== exit.kind || entry.mapSeq !== exit.mapSeq) {
    return false;
  }
  return entry.kind === 'symbol' ? entry.symbolBegin === exit.symbolBegin : entry.pc === exit.pc;
}

function threadKey(thread) {
  return String(thread);
}

export class CallLedger {
  #processes = new Map();
  #rows = [];

  #stack(process, thread, create = false) {
    let threads = this.#processes.get(process);
    if (!threads && create) {
      threads = new Map();
      this.#processes.set(process, threads);
    }
    const key = threadKey(thread);
    let stack = threads?.get(key);
    if (!stack && create) {
      stack = [];
      threads.set(key, stack);
    }
    return stack;
  }

  #removeThread(process, thread) {
    const threads = this.#processes.get(process);
    threads?.delete(threadKey(thread));
    if (threads?.size === 0) {
      this.#processes.delete(process);
    }
  }

  #record(frame, status, outcome, seq, exit = null) {
    const entry = frame.attribution;
    this.#rows.push({
      start: frame.seq,
      end: seq,
      process: entry.process,
      thread: frame.thread,
      image: entry.image ?? null,
      symbol: entry.symbol ?? null,
      operation: entry.operation ?? null,
      mode: entry.mode ?? null,
      mapSeq: entry.mapSeq,
      entryPc: entry.pc,
      exitPc: exit?.pc ?? null,
      attribution: entry.kind,
      status,
      outcome
    });
  }

  #abandon(stack, seq, reason) {
    for (const frame of stack) {
      if (frame.valid) {
        this.#record(frame, 'abandoned', reason, seq);
        frame.valid = false;
      }
    }
  }

  enter(event, attribution) {
    if (attribution.kind === 'unknown-process') {
      return null;
    }
    const stack = this.#stack(attribution.process, event.thread, true);
    if (stack.length >= maxDepth) {
      this.#abandon(stack, event.seq, 'stack-limit');
      this.#removeThread(attribution.process, event.thread);
      return 'stack-limit';
    }
    stack.push({ seq: event.seq, thread: event.thread, attribution, valid: true });
    return null;
  }

  leave(event, attribution) {
    const process = attribution.process;
    const stack = this.#stack(process, event.thread);
    if (!stack?.length) {
      return 'orphan-return';
    }
    const frame = stack.pop();
    if (!stack.length) {
      this.#removeThread(process, event.thread);
    }
    if (!attributionMatches(frame.attribution, attribution)) {
      this.#abandon([frame], event.seq, 'unmatched-return');
      if (stack.length) {
        this.#abandon(stack, event.seq, 'unmatched-return');
        this.#removeThread(process, event.thread);
      }
      return 'unmatched-return';
    }
    if (!frame.valid) {
      return 'invalidated-return';
    }
    this.#record(frame, 'completed', event.outcome, event.seq, attribution);
    return null;
  }

  revokeMapping(process, mapSeq, seq) {
    let count = 0;
    for (const stack of this.#processes.get(process)?.values() ?? []) {
      for (const frame of stack) {
        if (frame.valid && frame.attribution.mapSeq === mapSeq) {
          this.#abandon([frame], seq, 'mapping-unloaded');
          count += 1;
        }
      }
    }
    return count;
  }

  stop(process, seq, reason) {
    const threads = this.#processes.get(process);
    if (!threads) {
      return 0;
    }
    let count = 0;
    for (const stack of threads.values()) {
      count += stack.filter(frame => frame.valid).length;
      this.#abandon(stack, seq, reason);
    }
    this.#processes.delete(process);
    return count;
  }

  reset(seq, reason) {
    for (const process of this.#processes.keys()) {
      this.stop(process, seq, reason);
    }
  }

  get pending() {
    let count = 0;
    for (const threads of this.#processes.values()) {
      for (const stack of threads.values()) {
        count += stack.filter(frame => frame.valid).length;
      }
    }
    return count;
  }

  rows() {
    return this.#rows.map(row => ({ ...row }));
  }
}
