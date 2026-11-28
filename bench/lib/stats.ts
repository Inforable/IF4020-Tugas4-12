export interface RunStats {
  n: number;
  min: number;
  median: number;
  p95: number;
  max: number;
  mean: number;
}

export interface MeasureOptions {
  warmup?: number;
  runs?: number;
}

/**
 * Nearest-rank percentile on a sorted ascending array:
 * position = ceil(p * n) (1-based), per Tugas4-IF4020-2026.md Section 2.5.
 */
export function nearestRankPercentile(sortedAsc: readonly number[], p: number): number {
  if (sortedAsc.length === 0) throw new Error('Cannot compute percentile of empty array.');
  const rank = Math.ceil(p * sortedAsc.length);
  const idx = Math.min(Math.max(rank - 1, 0), sortedAsc.length - 1);
  return sortedAsc[idx];
}

export function summarize(samples: readonly number[]): RunStats {
  if (samples.length === 0) throw new Error('Cannot summarize empty samples.');
  const sorted = [...samples].sort((a, b) => a - b);
  const n = sorted.length;
  const mid = Math.floor(n / 2);
  const median = n % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  return {
    n,
    min: sorted[0],
    median,
    p95: nearestRankPercentile(sorted, 0.95),
    max: sorted[n - 1],
    mean: sum / n,
  };
}

/** Runs `warmup` unmeasured iterations followed by `runs` timed iterations using monotonic performance.now(). */
export function measureRuns(
  fn: () => void,
  opts: MeasureOptions = {},
): { samples: number[]; stats: RunStats } {
  const warmup = opts.warmup ?? 5;
  const runs = opts.runs ?? 30;
  for (let i = 0; i < warmup; i++) {
    fn();
  }
  const samples: number[] = [];
  for (let i = 0; i < runs; i++) {
    const t0 = performance.now();
    fn();
    samples.push(performance.now() - t0);
  }
  return { samples, stats: summarize(samples) };
}

/** Like measureRuns, but runs `setup` and `teardown` outside the timer for each iteration. */
export function measureRunsWithSetup<T>(
  setup: () => T,
  fn: (state: T) => void,
  teardown: (state: T) => void,
  opts: MeasureOptions = {},
): { samples: number[]; stats: RunStats } {
  const warmup = opts.warmup ?? 5;
  const runs = opts.runs ?? 30;
  for (let i = 0; i < warmup; i++) {
    const state = setup();
    try {
      fn(state);
    } finally {
      teardown(state);
    }
  }
  const samples: number[] = [];
  for (let i = 0; i < runs; i++) {
    const state = setup();
    try {
      const t0 = performance.now();
      fn(state);
      samples.push(performance.now() - t0);
    } finally {
      teardown(state);
    }
  }
  return { samples, stats: summarize(samples) };
}

export async function measureRunsAsync(
  fn: () => Promise<void>,
  opts: MeasureOptions = {},
): Promise<{ samples: number[]; stats: RunStats }> {
  const warmup = opts.warmup ?? 5;
  const runs = opts.runs ?? 30;
  for (let i = 0; i < warmup; i++) {
    await fn();
  }
  const samples: number[] = [];
  for (let i = 0; i < runs; i++) {
    const t0 = performance.now();
    await fn();
    samples.push(performance.now() - t0);
  }
  return { samples, stats: summarize(samples) };
}
