'use strict';

const DEFAULTS = {
  maxPerOwner: 120,
  maxPerKey: 1000,
  maxBytesPerOwner: 4_000_000,
  maxBytesPerKey: 16_000_000,
  taskTimeoutMs: 20_000,
};

function createUpdateQueue(options = {}) {
  let limits = { ...DEFAULTS, ...options };
  const lanes = new Map();

  const runTask = async (task, onExpire) => {
    const slot = { expired: false };
    let timer = null;
    const deadline = new Promise((resolve) => {
      timer = setTimeout(() => {
        slot.expired = true;
        if (onExpire) onExpire();
        resolve();
      }, limits.taskTimeoutMs);
      if (typeof timer.unref === 'function') timer.unref();
    });
    try {
      await Promise.race([task(slot), deadline]);
    } finally {
      clearTimeout(timer);
    }
  };

  // Returns null when the lane is full. A timed-out task must check slot.expired before writing.
  const run = (key, owner, task, { bytes = 0, onExpire = null } = {}) => {
    const lane = lanes.get(key) || { tail: Promise.resolve(), count: 0, bytes: 0, owners: new Map() };
    const usage = lane.owners.get(owner) || { count: 0, bytes: 0 };
    if (lane.count >= limits.maxPerKey || lane.bytes + bytes > limits.maxBytesPerKey) return null;
    if (usage.count >= limits.maxPerOwner || usage.bytes + bytes > limits.maxBytesPerOwner) return null;
    lanes.set(key, lane);
    lane.owners.set(owner, usage);
    for (const counter of [lane, usage]) {
      counter.count += 1;
      counter.bytes += bytes;
    }
    const result = lane.tail.then(() => runTask(task, onExpire)).finally(() => {
      for (const counter of [lane, usage]) {
        counter.count -= 1;
        counter.bytes -= bytes;
      }
      if (usage.count === 0) lane.owners.delete(owner);
      if (lane.count === 0) lanes.delete(key);
    });
    lane.tail = result.catch(() => {});
    return result;
  };

  const settled = (key) => (lanes.has(key) ? lanes.get(key).tail : Promise.resolve());
  const configure = (overrides = {}) => { limits = { ...DEFAULTS, ...options, ...overrides }; };

  return { run, settled, configure, size: () => lanes.size };
}

module.exports = { createUpdateQueue };
