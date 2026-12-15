// Regular expressions on hostile input: two guards, so that no match can run without end.
// 1. Process-wide, switched on before any expression runs (util/env.ts, the first import of every entry point): V8
//    stops a match that backtracks too much and finishes it with its linear-time engine. That engine takes the
//    expressions without lookahead, back-reference or i, u, v, d flag; the others keep backtracking.
// 2. timeboxed(): a hard time budget for one piece of synchronous work. It applies to the expressions the analyzed
//    content writes itself (a script's -replace, a JavaScript program's RegExp, a Sigma rule's |re), which can be built
//    never to finish, and to the work that runs them.
import { setFlagsFromString } from 'node:v8';
import vm from 'node:vm';

let fallback = false;
try {
  setFlagsFromString('--enable-experimental-regexp-engine-on-excessive-backtracks');
  fallback = true;
} catch {
  /* a runtime without V8 flags: timeboxed() still applies */
}

/** Whether the linear-time fallback is switched on in this process. */
export const regexFallback = (): boolean => fallback;

/**
 * Whether the linear-time fallback can take over this expression when it backtracks too much: no lookahead, no
 * back-reference, no i, u, v or d flag. Conservative: an escaped "(?=" or "\1" counts too.
 */
export function linearFallback(re: RegExp): boolean {
  return fallback && !/[iuvd]/.test(re.flags) && !/\(\?[=!]|\\[1-9]|\\k</.test(re.source);
}

/**
 * The time one match by an expression written by the analyzed content may take, in milliseconds: the regex_ms
 * setting (variable OPSIS_REGEX_MS), 5 seconds by default.
 */
export function untrustedRegexMs(): number {
  const n = Number(process.env.OPSIS_REGEX_MS);
  return Number.isFinite(n) && n >= 1 ? n : 5000;
}

/** `ms` milliseconds in words: "5 s", "1.5 s", "250 ms". */
export const duration = (ms: number): string => (ms >= 1000 ? `${Number((ms / 1000).toFixed(1))} s` : `${ms} ms`);

/** Raised when timeboxed work runs out of time. */
export class TimeUp extends Error {
  readonly ms: number;
  constructor(ms: number) {
    super(`stopped after ${duration(ms)}`);
    this.name = 'TimeUp';
    this.ms = ms;
  }
}

let realm: vm.Context | undefined, call: vm.Script | undefined;

/**
 * Runs synchronous work and stops it once `ms` milliseconds have passed, even in the middle of a regular-expression
 * match: TimeUp is raised. Budgets nest, each one applying. A stop skips the finally blocks of the work itself: the
 * work must not leave shared state half changed (compute first, record afterwards).
 */
export function timeboxed<T>(f: () => T, ms: number): T {
  realm ??= vm.createContext({});
  call ??= new vm.Script('f()');
  const prev = realm.f;
  realm.f = f;
  try {
    return call.runInContext(realm, { timeout: Math.max(1, Math.ceil(ms)) }) as T;
  } catch (e: any) {
    if (e?.code === 'ERR_SCRIPT_EXECUTION_TIMEOUT') throw new TimeUp(ms);
    throw e;
  } finally {
    realm.f = prev;
  }
}
