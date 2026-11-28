import type { Disposable } from './types.js';

export class Scope {
  private readonly objs: Disposable[] = [];

  own<T extends Disposable>(obj: T): T {
    this.objs.push(obj);
    return obj;
  }

  dispose(): void {
    for (const o of this.objs.splice(0).reverse()) o.delete();
  }
}

export function withScope<T>(fn: (scope: Scope) => T): T {
  const scope = new Scope();
  try {
    return fn(scope);
  } finally {
    scope.dispose();
  }
}
