// Passerelle « invoke_* » en WebAssembly : les appels protégés (try du C++) restent dans WebAssembly
// au lieu de traverser JavaScript à chaque appel. Gain mesuré : environ deux fois plus rapide.

const leb = (n: number): number[] => { const o: number[] = []; do { let b = n & 0x7f; n >>>= 7; if (n) b |= 0x80; o.push(b); } while (n); return o; };
const vec = (l: number[][]): number[] => [...leb(l.length), ...l.flat()];
const str = (s: string): number[] => { const b = [...new TextEncoder().encode(s)]; return [...leb(b.length), ...b]; };
const sec = (id: number, body: number[]): number[] => [id, ...leb(body.length), ...body];
const VT: Record<string, number> = { i: 0x7f, j: 0x7e, f: 0x7d, d: 0x7c };
const ZERO: Record<string, number[]> = { v: [], i: [0x41, 0], j: [0x42, 0], f: [0x43, 0, 0, 0, 0], d: [0x44, 0, 0, 0, 0, 0, 0, 0, 0] };

/** Module : importe env.check, env.t (copie de la table du programme) et env.h (pile : lire, rétablir, signaler). */
export function invokeModule(names: string[]): Uint8Array | null {
  const sigs = names.map((n) => n.slice(7));
  if (sigs.some((s) => !/^[vijfd][ijfd]*$/.test(s))) return null;
  const types: number[][] = [], seen = new Map<string, number>();
  const type = (p: number[], r: number[]): number => { const k = `${p}|${r}`; let i = seen.get(k); if (i === undefined) { i = types.length; seen.set(k, i); types.push([0x60, ...leb(p.length), ...p, ...leb(r.length), ...r]); } return i; };
  const tCheck = type([], [0x7f]), tGet = tCheck, tRestore = type([0x7f], []), tThrew = type([0x7f, 0x7f], []);
  const fns = sigs.map((s) => { const r = s[0] === 'v' ? [] : [VT[s[0]]], a = [...s.slice(1)].map((c) => VT[c]); return { s, n: a.length, outer: type([0x7f, ...a], r), inner: type(a, r), bt: r.length ? r[0] : 0x40 }; });
  const imports = [[...str('env'), ...str('check'), 0x00, ...leb(tCheck)], [...str('env'), ...str('t'), 0x01, 0x70, 0x00, 0x00], [...str('env'), ...str('h'), 0x01, 0x70, 0x00, 0x03]];
  const codes = fns.map((f) => {
    const L = f.n + 1, args: number[] = [];
    for (let i = 1; i <= f.n; i++) args.push(0x20, ...leb(i));
    const body = [
      0x01, 0x01, 0x7f, // une variable locale i32 : la pile
      0x41, 0, 0x11, ...leb(tGet), 0x01, 0x21, ...leb(L), // pile = h[0]()
      0x06, f.bt, ...args, 0x20, 0, 0x11, ...leb(f.inner), 0x00, // try { t[i](…) }
      0x19, // catch_all
      0x10, 0, 0x45, 0x04, 0x40, 0x09, 1, 0x0b, // si ce n'est pas une exception C++ : la relancer
      0x20, ...leb(L), 0x41, 1, 0x11, ...leb(tRestore), 0x01, // h[1](pile)
      0x41, 1, 0x41, 0, 0x41, 2, 0x11, ...leb(tThrew), 0x01, // h[2](1, 0)
      ...ZERO[f.s[0]], 0x0b, 0x0b,
    ];
    return [...leb(body.length), ...body];
  });
  return Uint8Array.from([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, ...sec(1, vec(types)), ...sec(2, vec(imports)), ...sec(3, vec(fns.map((f) => leb(f.outer)))), ...sec(7, vec(names.map((n, i) => [...str(n), 0x00, ...leb(1 + i)]))), ...sec(10, vec(codes))]);
}
let cached: { key: string; mod: WebAssembly.Module | null } | undefined;
export interface Invoke { exports: Record<string, any>; attach(main: any): void }
/** Prépare la passerelle ; null si ce moteur WebAssembly ne la prend pas en charge. */
export function invokeBridge(names: string[], check: () => number): Invoke | null {
  if (process.env.REVELIX_NO_BRIDGE) return null;
  const key = names.join();
  if (cached?.key !== key) { let mod: WebAssembly.Module | null = null; try { const b = invokeModule(names); if (b && WebAssembly.validate(b as any)) mod = new WebAssembly.Module(b as any); } catch { /* non pris en charge */ } cached = { key, mod }; }
  if (!cached!.mod) return null;
  const t = new WebAssembly.Table({ element: 'anyfunc', initial: 0 }), h = new WebAssembly.Table({ element: 'anyfunc', initial: 3 });
  const inst = new WebAssembly.Instance(cached!.mod, { env: { check, t, h } });
  return {
    exports: inst.exports as any,
    attach(main) {
      const src: WebAssembly.Table = main.__indirect_function_table;
      t.grow(src.length);
      for (let i = 0; i < src.length; i++) { const f = src.get(i); if (f) t.set(i, f); }
      h.set(0, main.emscripten_stack_get_current); h.set(1, main._emscripten_stack_restore); h.set(2, main.setThrew);
    },
  };
}
