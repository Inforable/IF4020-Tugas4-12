import SEAL from 'node-seal';

export type Seal = Awaited<ReturnType<typeof SEAL>>;

let sealPromise: Promise<Seal> | undefined;

export function loadSeal(): Promise<Seal> {
  sealPromise ??= SEAL().catch((e: unknown) => {
    sealPromise = undefined;
    throw e;
  });
  return sealPromise;
}
