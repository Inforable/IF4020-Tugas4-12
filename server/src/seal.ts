import SEAL from 'node-seal';

export const seal = await SEAL();

let live = 0;
/** Number of tracked SEAL objects not yet deleted (for leak tests). */
export const leakCount = () => live;

/** Collects WASM objects and frees them all on dispose. */
export class Scope {
  private objs: { delete(): void }[] = [];
  own<T extends { delete(): void }>(obj: T): T {
    this.objs.push(obj);
    live++;
    return obj;
  }
  dispose(): void {
    for (const o of this.objs.reverse()) {
      o.delete();
      live--;
    }
    this.objs = [];
  }
}

export function withScope<T>(fn: (s: Scope) => T): T {
  const s = new Scope();
  try {
    return fn(s);
  } finally {
    s.dispose();
  }
}

export type SEALContext = InstanceType<typeof seal.SEALContext>;
