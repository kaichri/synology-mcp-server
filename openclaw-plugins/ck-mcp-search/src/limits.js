/**
 * Small signal-aware concurrency limiter.
 *
 * Every web search performs an MCP initialize + tool call, so bounding active
 * searches protects CK MCP and the NAS without serializing independent jobs.
 */
export function createLimiter(max) {
  if (!Number.isInteger(max) || max < 1) {
    throw new Error("limiter max must be a positive integer");
  }
  let active = 0;
  const queue = [];

  function wakeWaiters() {
    while (active < max && queue.length > 0) {
      const waiter = queue.shift();
      if (waiter.cancelled) {
        continue;
      }
      active += 1;
      waiter.resolve();
    }
  }

  async function run(fn, signal) {
    if (signal?.aborted) {
      throw abortError(signal);
    }
    if (active >= max) {
      await new Promise((resolve, reject) => {
        const waiter = {
          cancelled: false,
          resolve: () => {
            cleanup();
            resolve();
          },
          reject,
        };
        const onAbort = () => {
          if (waiter.cancelled) {
            return;
          }
          waiter.cancelled = true;
          const index = queue.indexOf(waiter);
          if (index !== -1) {
            queue.splice(index, 1);
          }
          cleanup();
          reject(abortError(signal));
        };
        const cleanup = () => {
          signal?.removeEventListener("abort", onAbort);
        };
        signal?.addEventListener("abort", onAbort, { once: true });
        queue.push(waiter);
      });
    } else {
      active += 1;
    }
    try {
      return await fn();
    } finally {
      active -= 1;
      wakeWaiters();
    }
  }

  return {
    run,
    get active() {
      return active;
    },
    get pending() {
      return queue.length;
    },
  };
}

export function abortError(signal) {
  if (signal?.reason instanceof Error) {
    return signal.reason;
  }
  const error = new Error("The operation was aborted");
  error.name = "AbortError";
  return error;
}
