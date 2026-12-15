// Python pickle: a program for a small stack machine, and the format of PyTorch, scikit-learn and joblib models. It is
// read here without running anything: every instruction is decoded, the objects it would build are described, and
// every function it would call is listed and judged.
import { cutText, plural } from '../util/cut.ts';
import { pickleOps } from './pickleops.ts';
import { CONST, marshalSource, rawSource, type RawCode } from '../managed/pyguess.ts';

// ---------- Objects ----------
export type Node =
  | { k: 'num'; v: number | bigint; float?: boolean } | { k: 'str'; v: string } | { k: 'bytes' | 'bytearray'; v: Buffer } | { k: 'none' } | { k: 'bool'; v: boolean }
  | { k: 'list' | 'tuple' | 'set' | 'frozenset'; items: Node[] } | { k: 'dict'; pairs: [Node, Node][] }
  | { k: 'global'; mod: string; name: string } | { k: 'ext'; code: number } | { k: 'buffer' } | { k: 'pers'; id: Node } | { k: 'missing' }
  | { k: 'call'; fn: Node; args: Node; kw?: Node; how: string; pos: number; state: Node[]; items: Node[]; pairs: [Node, Node][]; raw?: { off: number; bytes: number } };
export type CallNode = Extract<Node, { k: 'call' }>;
const isSeq = (n: Node): n is Extract<Node, { k: 'list' | 'tuple' | 'set' | 'frozenset' }> => n.k === 'list' || n.k === 'tuple' || n.k === 'set' || n.k === 'frozenset';

export interface PickleProgram {
  start: number; end: number; protocol: number; ops: number; result: Node; calls: CallNode[]; globals: Map<string, { mod: string; name: string; count: number; called: boolean }>;
  anomalies: string[];
  /** Places where the instructions are interrupted: raw values of a joblib array (`bytes`), or a pickle nested in it. */
  jumps: { at: number; to: number; bytes?: number }[];
}
const PY2: Record<string, string> = { __builtin__: 'builtins', copy_reg: 'copyreg', Queue: 'queue', SocketServer: 'socketserver', ConfigParser: 'configparser', cPickle: 'pickle', _winreg: 'winreg', thread: '_thread', StringIO: 'io', cStringIO: 'io', commands: 'subprocess', httplib: 'http.client', urllib2: 'urllib.request', UserDict: 'collections', UserList: 'collections', UserString: 'collections' };
const full = (g: { mod: string; name: string }) => `${g.mod}.${g.name}`;
/** The name after Python's own Python 2 → 3 renaming. */
export const modern = (mod: string, name: string): string => `${PY2[mod] ?? mod}.${name}`;
const DTYPE: Record<string, number> = { b1: 1, i1: 1, u1: 1, i2: 2, u2: 2, f2: 2, i4: 4, u4: 4, f4: 4, i8: 8, u8: 8, f8: 8, c8: 8, c16: 16, f16: 16, M8: 8, m8: 8 };
const asStr = (n: Node | undefined): string | null => (n?.k === 'str' ? n.v : n?.k === 'bytes' ? n.v.toString('latin1') : null);
const asNum = (n: Node | undefined): number | null => (n?.k === 'num' ? Number(n.v) : n?.k === 'bool' ? Number(n.v) : null);
const tupleOf = (n: Node | undefined): Node[] => (n && (n.k === 'tuple' || n.k === 'list') ? n.items : []);
const dictGet = (n: Node | undefined, key: string): Node | undefined => (n?.k === 'dict' || n?.k === 'call' ? n.pairs.find(([k]) => asStr(k) === key)?.[1] : undefined);
/** The node itself when it is a call to a function whose name matches, else null. */
export const callOf = (n: Node | undefined, re: RegExp): CallNode | null => (n?.k === 'call' && n.fn.k === 'global' && re.test(modern(n.fn.mod, n.fn.name)) ? n : null);
/** Type and width of a numpy dtype object. */
function npType(n: Node | undefined): { name: string; width: number; object: boolean } | null {
  const c = callOf(n, /^numpy(\._?core\.multiarray)?\.dtype$/);
  if (!c) { const s = asStr(n); return s ? npName(s, '') : n?.k === 'global' ? npName(n.name, '') : null; }
  const s = asStr(tupleOf(c.args)[0]) ?? '', order = asStr(tupleOf(c.state[0])[1]) ?? '';
  const st = tupleOf(c.state[0]), names = st.length > 3 && st[3].k === 'tuple' ? st[3].items.map((x) => asStr(x) ?? '?') : null;
  if (names?.length) { const w = asNum(st[5]) ?? Number(s.slice(1)) ?? 0; return { name: `record(${names.join(', ')})`, width: w, object: false }; }
  return npName(s, order);
}
function npName(s: string, order: string): { name: string; width: number; object: boolean } {
  const t = s.replace(/^[<>|=]/, ''), N: Record<string, string> = { b: 'bool', i: 'int', u: 'uint', f: 'float', c: 'complex', M: 'datetime', m: 'timedelta' }, m = t.match(/^([biufcMm])(\d+)$/);
  const big = order === '>' || /^>/.test(s) ? ' (big-endian)' : '';
  if (m) return { name: (t === 'b1' ? 'bool' : `${N[m[1]]}${Number(m[2]) * 8}`) + big, width: DTYPE[t] ?? Number(m[2]), object: false };
  const str = t.match(/^([SUVa])(\d+)$/);
  if (str) return { name: str[1] === 'U' ? `text[${str[2]}]` : str[1] === 'V' ? `void[${str[2]}]` : `bytes[${str[2]}]`, width: Number(str[2]) * (str[1] === 'U' ? 4 : 1), object: false };
  if (/^O/.test(t) || t === 'object') return { name: 'object', width: 8, object: true };
  const L: Record<string, [string, number]> = { float64: ['float64', 8], float32: ['float32', 4], float16: ['float16', 2], int64: ['int64', 8], int32: ['int32', 4], int16: ['int16', 2], int8: ['int8', 1], uint8: ['uint8', 1], uint16: ['uint16', 2], uint32: ['uint32', 4], uint64: ['uint64', 8], bool_: ['bool', 1], bool: ['bool', 1] };
  return L[t] ? { name: L[t][0] + big, width: L[t][1], object: false } : { name: t || '?', width: 0, object: false };
}

/** Describes what the program at `start` would build. `maxOps` bounds the work (0: none) and the cut is stated. */
export function readPickle(b: Buffer, start = 0, o: { maxOps?: number } = {}): PickleProgram {
  const max = o.maxOps ?? 20_000_000, memo = new Map<number, Node>(), globals: PickleProgram['globals'] = new Map(), calls: CallNode[] = [], anomalies: string[] = [], meta: Node[][] = [], jumps: PickleProgram['jumps'] = [];
  let st: Node[] = [], protocol = 0, ops = 0, end = start, result: Node = { k: 'missing' };
  const odd = (s: string) => { if (anomalies.length < 200 && !anomalies.includes(s)) anomalies.push(s); };
  const pop = (pos: number): Node => { const v = st.pop(); if (!v) { odd(`empty stack at 0x${pos.toString(16)}`); return { k: 'missing' }; } return v; };
  const mark = (pos: number): Node[] => { const items = st; const m = meta.pop(); if (!m) { odd(`no MARK for the instruction at 0x${pos.toString(16)}`); st = []; return items; } st = m; return items; };
  const glob = (mod: string, name: string): Node => { const g = globals.get(`${mod}\0${name}`) ?? { mod, name, count: 0, called: false }; g.count++; globals.set(`${mod}\0${name}`, g); return { k: 'global', mod, name }; };
  const call = (fn: Node, args: Node, how: string, pos: number, kw?: Node): CallNode => { const n: CallNode = { k: 'call', fn, args, kw, how, pos, state: [], items: [], pairs: [] }; calls.push(n); if (fn.k === 'global') globals.get(`${fn.mod}\0${fn.name}`)!.called = true; return n; };
  const pairs = (l: Node[], pos: number): [Node, Node][] => { if (l.length % 2) odd(`odd number of dictionary items at 0x${pos.toString(16)}`); const r: [Node, Node][] = []; for (let i = 0; i + 1 < l.length; i += 2) r.push([l[i], l[i + 1]]); return r; };
  const str = (v: string): Node => ({ k: 'str', v });
  let p = start;
  outer: for (;;) {
    let skip = 0;
    for (const i of pickleOps(b, p)) {
      const pos = i.pos; end = i.end; ops++;
      if (max && ops > max) { anomalies.push(`reading stopped after ${plural(max, 'instruction')} (at 0x${pos.toString(16)})`); break outer; }
      switch (i.op) {
        case 'PROTO': protocol = i.num!; if (i.num! > 5) odd(`protocol ${i.num} is unknown (the latest is 5)`); break;
        case 'FRAME': break;
        case 'STOP': result = pop(pos); if (st.length) odd(`${plural(st.length, 'object')} left on the stack at the end: hidden content, see the source view`); break outer;
        case 'MARK': meta.push(st); st = []; break;
        case 'POP': if (st.length) st.pop(); else mark(pos); break;
        case 'POP_MARK': mark(pos); break;
        case 'DUP': st.push(st[st.length - 1] ?? { k: 'missing' }); break;
        case 'NONE': st.push({ k: 'none' }); break;
        case 'NEWTRUE': st.push({ k: 'bool', v: true }); break;
        case 'NEWFALSE': st.push({ k: 'bool', v: false }); break;
        case 'INT': st.push(i.text === '01' ? { k: 'bool', v: true } : i.text === '00' ? { k: 'bool', v: false } : { k: 'num', v: big(i.text!) }); break;
        case 'LONG': st.push({ k: 'num', v: big(i.text!.replace(/L$/, '')) }); break;
        case 'BININT': case 'BININT1': case 'BININT2': st.push({ k: 'num', v: i.num! }); break;
        case 'LONG1': case 'LONG4': st.push({ k: 'num', v: i.big! }); break;
        case 'FLOAT': st.push({ k: 'num', v: Number(i.text), float: true }); break;
        case 'BINFLOAT': st.push({ k: 'num', v: i.num!, float: true }); break;
        case 'STRING': st.push(str(unquote(i.text!))); break;
        case 'BINSTRING': case 'SHORT_BINSTRING': { const s = i.data!; st.push(printable(s) ? str(s.toString('latin1')) : { k: 'bytes', v: s }); break; }
        case 'UNICODE': st.push(str(i.text!.replace(/\\u([0-9a-fA-F]{4})|\\U([0-9a-fA-F]{8})/g, (_m, a, c) => String.fromCodePoint(Math.min(0x10ffff, parseInt(a ?? c, 16)))))); break;
        case 'BINUNICODE': case 'SHORT_BINUNICODE': case 'BINUNICODE8': st.push(str(i.data!.toString('utf8'))); break;
        case 'BINBYTES': case 'SHORT_BINBYTES': case 'BINBYTES8': st.push({ k: 'bytes', v: i.data! }); break;
        case 'BYTEARRAY8': st.push({ k: 'bytearray', v: i.data! }); break;
        case 'NEXT_BUFFER': st.push({ k: 'buffer' }); break;
        case 'READONLY_BUFFER': break;
        case 'EMPTY_LIST': st.push({ k: 'list', items: [] }); break;
        case 'EMPTY_TUPLE': st.push({ k: 'tuple', items: [] }); break;
        case 'EMPTY_DICT': st.push({ k: 'dict', pairs: [] }); break;
        case 'EMPTY_SET': st.push({ k: 'set', items: [] }); break;
        // mark() gives the previous stack back: its items are taken before the push
        case 'LIST': case 'TUPLE': case 'FROZENSET': { const items = mark(pos); st.push({ k: i.op === 'LIST' ? 'list' : i.op === 'TUPLE' ? 'tuple' : 'frozenset', items }); break; }
        case 'DICT': { const items = mark(pos); st.push({ k: 'dict', pairs: pairs(items, pos) }); break; }
        case 'TUPLE1': st.push({ k: 'tuple', items: [pop(pos)] }); break;
        case 'TUPLE2': { const y = pop(pos), x = pop(pos); st.push({ k: 'tuple', items: [x, y] }); break; }
        case 'TUPLE3': { const z = pop(pos), y = pop(pos), x = pop(pos); st.push({ k: 'tuple', items: [x, y, z] }); break; }
        case 'APPEND': { const v = pop(pos), t = st[st.length - 1]; add(t, [v], pos); break; }
        case 'APPENDS': case 'ADDITEMS': { const v = mark(pos), t = st[st.length - 1]; add(t, v, pos); break; }
        case 'SETITEM': { const v = pop(pos), k = pop(pos), t = st[st.length - 1]; put(t, [[k, v]], pos); break; }
        case 'SETITEMS': { const v = mark(pos), t = st[st.length - 1]; put(t, pairs(v, pos), pos); break; }
        case 'GLOBAL': st.push(glob(i.text!, i.text2!)); break;
        case 'STACK_GLOBAL': { const n = pop(pos), m = pop(pos), a = asStr(m), c = asStr(n); if (a === null || c === null) odd(`computed import name at 0x${pos.toString(16)}`); st.push(glob(a ?? '?', c ?? '?')); break; }
        case 'EXT1': case 'EXT2': case 'EXT4': st.push({ k: 'ext', code: i.num! }); break;
        case 'INST': { const args = mark(pos); st.push(call(glob(i.text!, i.text2!), { k: 'tuple', items: args }, 'INST', pos)); break; }
        case 'OBJ': { const l = mark(pos), fn = l.shift() ?? { k: 'missing' }; st.push(call(fn, { k: 'tuple', items: l }, 'OBJ', pos)); break; }
        case 'REDUCE': { const a = pop(pos), fn = pop(pos); st.push(call(fn, a, 'REDUCE', pos)); break; }
        case 'NEWOBJ': { const a = pop(pos), fn = pop(pos); st.push(call(fn, a, 'NEWOBJ', pos)); break; }
        case 'NEWOBJ_EX': { const kw = pop(pos), a = pop(pos), fn = pop(pos); st.push(call(fn, a, 'NEWOBJ_EX', pos, kw)); break; }
        case 'BUILD': {
          const s = pop(pos), t = st[st.length - 1];
          if (t?.k === 'call') t.state.push(s); else odd(`BUILD on something that is not an object at 0x${pos.toString(16)}`);
          // joblib: the raw values of an array follow its description, inside the instruction stream
          const w = callOf(t, /(^|\.)joblib\.numpy_pickle\.NumpyArrayWrapper$/);
          if (w) {
            const dt = npType(dictGet(s, 'dtype')), shape = tupleOf(dictGet(s, 'shape')).map((x) => asNum(x) ?? 0), align = asNum(dictGet(s, 'numpy_array_alignment_bytes'));
            let q = i.end;
            if (dt?.object) { const sub = readPickle(b, q, o); w.items.push(sub.result); calls.push(...sub.calls); for (const [k, g] of sub.globals) { const c = globals.get(k); if (c) { c.count += g.count; c.called ||= g.called; } else globals.set(k, g); } q = sub.end; jumps.push({ at: i.end, to: q }, ...sub.jumps); } else {
              if (align !== null) q += 1 + (b[q] ?? 0);
              const n = shape.reduce((x, y) => x * y, 1) * (dt?.width ?? 0);
              if (!dt?.width) { odd(`array of unknown type at 0x${pos.toString(16)}: the following bytes cannot be located`); break outer; }
              w.raw = { off: q, bytes: n }; q += n; jumps.push({ at: i.end, to: q, bytes: n });
            }
            skip = q; break;
          }
          break;
        }
        case 'PERSID': st.push({ k: 'pers', id: str(i.text!) }); break;
        case 'BINPERSID': st.push({ k: 'pers', id: pop(pos) }); break;
        case 'GET': case 'BINGET': case 'LONG_BINGET': { const n = i.num ?? Number(i.text), v = memo.get(n); if (!v) odd(`memo ${n} read before being written, at 0x${pos.toString(16)}`); st.push(v ?? { k: 'missing' }); break; }
        case 'PUT': case 'BINPUT': case 'LONG_BINPUT': { const v = st[st.length - 1]; if (v) memo.set(i.num ?? Number(i.text), v); break; }
        case 'MEMOIZE': { const v = st[st.length - 1]; if (v) memo.set(memo.size, v); break; }
      }
      if (skip) break;
    }
    if (!skip) break;
    if (skip >= b.length) { anomalies.push('file cut inside the values of an array'); end = b.length; break; }
    p = skip;
  }
  return { start, end, protocol, ops, result, calls, globals, anomalies, jumps };
  function add(t: Node | undefined, v: Node[], pos: number): void { if (t?.k === 'list' || t?.k === 'set' || t?.k === 'call') for (const x of v) t.items.push(x); else odd(`append on something that is not a list at 0x${pos.toString(16)}`); }
  function put(t: Node | undefined, v: [Node, Node][], pos: number): void { if (t?.k === 'dict' || t?.k === 'call') for (const x of v) t.pairs.push(x); else odd(`item set on something that is not a dictionary at 0x${pos.toString(16)}`); }
}
const big = (s: string): number | bigint => { const t = s.trim(); if (!/^[+-]?\d+$/.test(t)) { const n = Number(t); return n; } const v = BigInt(t); return v >= -9007199254740991n && v <= 9007199254740991n ? Number(v) : v; };
const printable = (b: Buffer): boolean => { for (const c of b) if (c > 126 || (c < 32 && c !== 9 && c !== 10 && c !== 13)) return false; return true; };
/** The text of a Python string literal. */
function unquote(s: string): string {
  const t = s.trim(), q = t[0];
  if ((q !== "'" && q !== '"') || t[t.length - 1] !== q) return t;
  return t.slice(1, -1).replace(/\\(x[0-9a-fA-F]{2}|[0-7]{1,3}|[\s\S])/g, (_m, e: string) => (e[0] === 'x' && e.length === 3 ? String.fromCharCode(parseInt(e.slice(1), 16)) : /^[0-7]/.test(e) ? String.fromCharCode(parseInt(e, 8) & 255) : ({ n: '\n', t: '\t', r: '\r', b: '\b', f: '\f', v: '\v', a: '\x07' } as Record<string, string>)[e] ?? (e === '\\' || e === "'" || e === '"' ? e : `\\${e}`)));
}

/** All the pickles that follow one another in a file (legacy PyTorch, several dump() calls), and the bytes after them. */
export function pickles(b: Buffer, o: { maxOps?: number; max?: number } = {}): { list: PickleProgram[]; rest: number; error?: string } {
  const list: PickleProgram[] = [], max = o.max ?? 1000;
  let p = 0, error: string | undefined;
  while (p < b.length && list.length < max) {
    const first = list.length === 0;
    // After the first one, only what begins like a pickle is read: a model can be followed by its raw weights
    if (!first && !(b[p] === 0x80 && b[p + 1] >= 1 && b[p + 1] <= 5)) break;
    try { const r = readPickle(b, p, o); list.push(r); if (r.end <= p) break; p = r.end; if (r.anomalies.some((a) => /^(reading stopped|file cut)/.test(a))) break; } catch (e: any) { if (first) throw e; error = e.message; break; }
  }
  return { list, rest: p, error };
}

// ---------- Judgement ----------
export type Risk = 'command' | 'code' | 'rebuild' | 'reach' | 'file' | 'network' | 'nested' | 'data' | 'library' | 'unknown';
export const RISK_TEXT: Record<Risk, string> = { command: 'runs a system command', code: 'runs Python code or loads native code', rebuild: 'rebuilds a function or a class whose code is stored in the file', reach: 'can reach any function through its name', file: 'reads or writes files', network: 'opens a network connection', nested: 'loads another pickle', data: 'builds plain data', library: 'class or function of a known library', unknown: 'class or function of the project or of an unlisted library: not judged' };
const rx = (s: string) => new RegExp(`^(?:${s})$`);
// Only names that Python itself can import: each rule says what the function can do when a pickle calls it
const RULES: [RegExp, Risk][] = [
  [rx('builtins\\.(set|frozenset|dict|list|tuple|int|float|str|bytes|bytearray|complex|slice|range|xrange|object|bool|long|unicode|type|NotImplementedType|Ellipsis|enumerate|zip|reversed|property|super|\\w*(Error|Exception|Warning|Iteration|Interrupt))'), 'data'],
  [rx('collections\\.(OrderedDict|defaultdict|Counter|deque|ChainMap|UserDict|UserList|UserString|IterableUserDict)|copyreg\\.(_reconstructor|__newobj__|__newobj_ex__|_reduce_ex)|_codecs\\.encode|datetime\\.\\w+|decimal\\.\\w+|fractions\\.Fraction|uuid\\.(UUID|SafeUUID)|ipaddress\\.\\w+|array\\.(array|_array_reconstructor)|zoneinfo\\.\\w+(\\._unpickle)?|re\\._compile|types\\.(SimpleNamespace|MappingProxyType|GenericAlias)|enum\\.\\w+|random\\.Random|pathlib\\.(Pure\\w*Path|PosixPath|WindowsPath|Path)|string\\.Template|typing\\.\\w+|time\\.struct_time|logging\\.(Logger|getLogger)|_collections_abc\\.\\w+|itertools\\.\\w+'), 'data'],
  [rx('numpy\\.(ndarray|dtype|generic|bool_?|u?int\\d*|float\\d*|complex\\d*|str_|bytes_|void|datetime64|timedelta64|matrix|recarray|record|random\\.\\w+(\\.\\w+)*)|numpy\\.(_?core)\\.(multiarray\\.(_reconstruct|scalar|ndarray|dtype)|numeric\\._frombuffer|records\\.\\w+)|numpy\\.ma\\.core\\.\\w+|numpy\\.dtypes\\.\\w+'), 'data'],
  [rx('torch\\._utils\\._rebuild_\\w+|torch\\.(\\w*Storage|Size|device|dtype|Tensor|Generator|layout|memory_format|serialization\\._get_layout|_tensor\\._rebuild_from_type_v2|nn\\.parameter\\.\\w+|storage\\.(TypedStorage|UntypedStorage|_TypedStorage)|jit\\._pickle\\.\\w+|(b?float|u?int|complex|bool|double|half|long|short|quint|qint)\\w*)|__torch__\\..*'), 'data'],
  [rx('(posix|nt|os|posixpath|ntpath)\\.(system|popen\\w*|spawn\\w*|exec\\w*|posix_spawnp?|startfile|fork\\w*|_exit|kill\\w*)|subprocess\\..*|popen2\\..*|pty\\..*|pexpect\\..*|asyncio\\.(subprocess\\..*|create_subprocess_\\w+)|multiprocessing\\.(Process|popen\\w*\\..*|util\\.spawnv\\w*)|platform\\.popen|distutils\\.spawn\\..*|setuptools\\._distutils\\.spawn\\..*|sh\\..*|plumbum\\..*|fabric\\..*|invoke\\..*|ansible\\..*'), 'command'],
  [rx('builtins\\.(eval|exec|compile|execfile|input|raw_input|__import__|breakpoint|apply|reload|__build_class__|globals|locals|vars)|(runpy|code|codeop|timeit|bdb|pdb|cProfile|profile|trace|doctest|imp|_imp|importlib|pkgutil|zipimport|marshal|ctypes|_ctypes|cffi|ast|_xxsubinterpreters|_interpreters|idlelib|lib2to3|ensurepip|venv|pip|unittest|site|cgitb|pydoc|rlcompleter|gdb|IPython|numba|llvmlite|tkinter|_tkinter)(\\..*)?|types\\.(CodeType|FunctionType|LambdaType|MethodType|ModuleType|new_class)|sys\\.(settrace|setprofile|modules|meta_path|path_hooks|exit|call_tracing|_getframe)|signal\\..*|atexit\\..*|threading\\.(Thread|Timer|_start_new_thread)|_thread\\..*|numpy\\.(f2py\\..*|testing\\..*|distutils\\..*|ctypeslib\\.load_library)|torch\\.(hub\\..*|utils\\.(cpp_extension|bottleneck|collect_env|data\\.datapipes\\.utils\\.decoder)\\..*|_dynamo\\..*|_inductor\\..*|jit\\.unsupported_tensor_ops\\..*|fx\\.(experimental|graph|_symbolic_trace)\\..*|serialization\\.load|jit\\.load|package\\..*|testing\\..*|distributed\\.rpc\\..*|ops\\.load_library|classes\\.load_library)|pandas\\.(eval|core\\.computation\\..*)|sympy\\..*|cython\\..*|pyximport\\..*|jinja2\\..*|mako\\..*|yaml\\.(load|unsafe_load|full_load)'), 'code'],
  [rx('builtins\\.(getattr|setattr|delattr|hasattr|map|filter|iter|next|callable|sorted|min|max|sum|memoryview)|operator\\..*|_operator\\..*|functools\\.(partial|reduce|partialmethod|cached_property|singledispatch\\w*)|_functools\\..*|inspect\\..*|gc\\..*|weakref\\..*|contextlib\\..*|concurrent\\.futures\\..*|asyncio\\..*|multiprocessing\\..*'), 'reach'],
  [rx('builtins\\.(open|file)|(io|_io|_pyio)\\..*|(posix|nt|os)(\\.path)?(\\..*)?|(posixpath|ntpath|genericpath)\\..*|shutil\\..*|tempfile\\..*|fileinput\\..*|linecache\\..*|codecs\\.open|(zipfile|tarfile|gzip|bz2|lzma|zlib|glob|fnmatch|mmap|dbm|sqlite3|_sqlite3|netrc|configparser|winreg|msilib|csv|logging\\.(FileHandler|handlers\\..*|config\\..*))(\\..*)?|distutils\\..*|setuptools\\..*|pathlib\\..*|numpy\\.(memmap|fromfile|save\\w*|genfromtxt|loadtxt|DataSource|lib\\..*)|torch\\.(save|from_file)'), 'file'],
  [rx('(socket|_socket|ssl|_ssl|urllib|urllib3|requests|httpx|aiohttp|http|ftplib|smtplib|telnetlib|poplib|imaplib|nntplib|xmlrpc|webbrowser|paramiko|socketserver|asyncore|asynchat|wsgiref|twisted|tornado|websocket\\w*|boto3?|botocore|git|dulwich|huggingface_hub|uuid\\._\\w+|socks|nacl|smbprotocol|impacket)(\\..*)?'), 'network'],
  [rx('(\\w+\\.)*cloudpickle\\.(cloudpickle|cloudpickle_fast)\\.(_make_\\w+|_class_setstate|_function_\\w+|_builtin_type|_rehydrate_skeleton_class|_fill_function|_create_\\w+|_reconstruct_\\w+|types\\.\\w+|subimport|dynamic_subimport|_empty_cell_value|_gen_ellipsis|_gen_not_implemented)|dill\\._dill\\.(_create_\\w+|_load_type|_setattr|_import_module|_get_attr|_eval_repr)'), 'rebuild'],
  [rx('(pickle|_pickle|pickletools|cloudpickle|dill|shelve|jsonpickle|joblib\\.(numpy_pickle\\.(load|_unpickle)|load)|pandas\\.(read_pickle|io\\.pickle\\..*)|numpy\\.load|torch\\.load)(\\..*)?'), 'nested'],
  [rx('(torch|torchvision|torchaudio|transformers|tokenizers|sklearn|scipy|pandas|xgboost|lightgbm|catboost|joblib|numpy|tensorflow|keras|jax|jaxlib|flax|optax|timm|ultralytics|fairseq|pytorch_lightning|lightning|lightning_fabric|peft|diffusers|accelerate|datasets|spacy|thinc|gensim|nltk|statsmodels|networkx|PIL|cv2|sentence_transformers|safetensors|onnx|omegaconf|hydra|gym|gymnasium|stable_baselines3|dgl|torch_geometric|einops|imblearn|mlxtend|category_encoders|copulas|prophet|pmdarima|hdbscan|umap|annoy|faiss|polars|pyarrow|dask|_loss|sksurv)(\\..*)?'), 'library'],
];
export function riskOf(mod: string, name: string): Risk { const n = modern(mod, name); for (const [re, r] of RULES) if (re.test(n)) return r; return 'unknown'; }
const BAD: Risk[] = ['command', 'code', 'rebuild', 'reach', 'file', 'network', 'nested'];
/** Imports with what each one can do, the calls that matter, and a one-line verdict. */
export function judge(list: PickleProgram[]): { verdict: string; level: 'dangerous' | 'unknown' | 'clean'; imports: any[]; calls: any[] } {
  const all = new Map<string, { mod: string; name: string; count: number; called: boolean }>();
  for (const p of list) for (const [k, g] of p.globals) { const c = all.get(k); if (c) { c.count += g.count; c.called ||= g.called; } else all.set(k, { ...g }); }
  const imports = [...all.values()].map((g) => ({ import: full(g), can: RISK_TEXT[riskOf(g.mod, g.name)], risk: riskOf(g.mod, g.name), called: g.called, uses: g.count })).sort((a, b) => order(a.risk) - order(b.risk) || b.uses - a.uses);
  const calls = list.flatMap((p) => p.calls.filter((c) => c.fn.k !== 'global' || BAD.includes(riskOf(c.fn.mod, c.fn.name))).map((c) => ({ position: '0x' + c.pos.toString(16), call: cutText(`${expr(c.fn)}${argText(c)}`, 2000), can: c.fn.k === 'global' ? RISK_TEXT[riskOf(c.fn.mod, c.fn.name)] : 'the function called is itself computed' })));
  const bad = imports.filter((i) => BAD.includes(i.risk)), unk = imports.filter((i) => i.risk === 'unknown');
  const level = bad.length || calls.length ? 'dangerous' : unk.length ? 'unknown' : 'clean', why = [...new Set(bad.map((i) => `${i.import} ${i.can}`)), ...(calls.some((c) => /itself computed/.test(c.can)) ? ['a function called is itself computed'] : [])];
  const verdict = level === 'dangerous' ? `Loading this file can do more than build data: ${why.slice(0, 6).join('; ')}${why.length > 6 ? ` (+${why.length - 6} more)` : ''}` : level === 'unknown' ? `No known dangerous function; ${plural(unk.length, 'import')} of the project or of an unlisted library, to be judged by reading ${unk.length === 1 ? 'it' : 'them'}` : 'Only plain data and known libraries: no function that runs code, a command, or reaches files or the network';
  return { verdict, level, imports: imports.map(({ risk: _r, ...i }) => { void _r; return i; }), calls };
}
const order = (r: Risk) => ['command', 'code', 'rebuild', 'network', 'file', 'nested', 'reach', 'unknown', 'library', 'data'].indexOf(r);

// ---------- Rebuilt Python ----------
/** A Python string literal. */
export function pyStr(s: string): string {
  const q = s.includes("'") && !s.includes('"') ? '"' : "'";
  let r = q;
  for (const ch of s) {
    const c = ch.codePointAt(0)!;
    r += ch === '\\' ? '\\\\' : ch === q ? `\\${q}` : ch === '\n' ? '\\n' : ch === '\r' ? '\\r' : ch === '\t' ? '\\t' : c < 32 || c === 127 ? `\\x${c.toString(16).padStart(2, '0')}` : c >= 0xd800 && c <= 0xdfff ? `\\u${c.toString(16)}` : ch;
  }
  return r + q;
}
function pyBytes(b: Buffer, max: number): string {
  const n = Math.min(b.length, max);
  let s = '';
  for (let i = 0; i < n; i++) { const c = b[i]; s += c === 92 ? '\\\\' : c === 39 ? "\\'" : c === 10 ? '\\n' : c === 13 ? '\\r' : c === 9 ? '\\t' : c < 32 || c > 126 ? `\\x${c.toString(16).padStart(2, '0')}` : String.fromCharCode(c); }
  return b.length > n ? `<${b.length} bytes beginning with b'${s}'>` : `b'${s}'`;
}
const num = (n: Extract<Node, { k: 'num' }>): string => (n.float && typeof n.v === 'number' ? (Number.isNaN(n.v) ? "float('nan')" : !Number.isFinite(n.v) ? `float('${n.v > 0 ? '' : '-'}inf')` : Number.isInteger(n.v) && Math.abs(n.v) < 1e16 ? `${n.v}.0` : String(n.v)) : String(n.v));
interface Vars { name: Map<Node, string>; open: Set<Node>; bytes: number }
function expr(n: Node, v?: Vars): string {
  const nm = v?.name.get(n);
  if (nm) return nm;
  if (v) { if (v.open.has(n)) return '<itself>'; v.open.add(n); }
  try { return write(n, v); } finally { v?.open.delete(n); }
}
function write(n: Node, v?: Vars): string {
    switch (n.k) {
      case 'num': return num(n);
      case 'str': return pyStr(n.v);
      case 'bytes': return pyBytes(n.v, v?.bytes ?? 80);
      case 'bytearray': return `bytearray(${pyBytes(n.v, v?.bytes ?? 80)})`;
      case 'none': return 'None';
      case 'bool': return n.v ? 'True' : 'False';
      case 'list': return `[${n.items.map((x) => expr(x, v)).join(', ')}]`;
      case 'tuple': return n.items.length === 1 ? `(${expr(n.items[0], v)},)` : `(${n.items.map((x) => expr(x, v)).join(', ')})`;
      case 'set': return n.items.length ? `{${n.items.map((x) => expr(x, v)).join(', ')}}` : 'set()';
      case 'frozenset': return `frozenset({${n.items.map((x) => expr(x, v)).join(', ')}})`;
      case 'dict': return `{${n.pairs.map(([a, c]) => `${expr(a, v)}: ${expr(c, v)}`).join(', ')}}`;
      case 'global': return n.mod === '__builtin__' || n.mod === 'builtins' ? n.name : full(n);
      case 'ext': return `extension_registry[${n.code}]`;
      case 'buffer': return 'next(buffers)';
      case 'pers': return `persistent_load(${expr(n.id, v)})`;
      case 'missing': return '<nothing>';
      case 'call': return `${expr(n.fn, v)}${argText(n, v)}`;
    }
}
function argText(n: CallNode, v?: Vars): string {
  const a = n.args.k === 'tuple' ? n.args.items.map((x) => expr(x, v)) : [`*${expr(n.args, v)}`];
  if (n.kw?.k === 'dict') for (const [k, x] of n.kw.pairs) a.push(k.k === 'str' && /^[A-Za-z_]\w*$/.test(k.v) ? `${k.v}=${expr(x, v)}` : `**{${expr(k, v)}: ${expr(x, v)}}`);
  return `(${a.join(', ')})`;
}
const kids = (n: Node): Node[] => (isSeq(n) ? n.items : n.k === 'dict' ? n.pairs.flat() : n.k === 'pers' ? [n.id] : n.k === 'call' ? [n.fn, n.args, ...(n.kw ? [n.kw] : []), ...n.state, ...n.items, ...n.pairs.flat()] : []);
/** Equivalent Python: one line per call, in the order in which loading would make them. */
export function pickleSource(p: PickleProgram, o: { bytes?: number } = {}): string {
  const uses = new Map<Node, number>(), v: Vars = { name: new Map(), open: new Set(), bytes: o.bytes ?? 80 };
  const seen = new Set<Node>(), stack: Node[] = [p.result, ...p.calls];
  uses.set(p.result, 1);
  while (stack.length) { const n = stack.pop()!; if (seen.has(n)) continue; seen.add(n); for (const k of kids(n)) { uses.set(k, (uses.get(k) ?? 0) + 1); if (!seen.has(k)) stack.push(k); } }
  const mods = new Set<string>();
  for (const g of p.globals.values()) if (!/^(builtins|__builtin__|__main__)$/.test(g.mod)) mods.add(g.mod);
  const out: string[] = [...[...mods].sort().map((m) => (/^[\w.]+$/.test(m) ? `import ${m}` : `# import ${JSON.stringify(m)}`)), ...(mods.size ? [''] : [])];
  // Containers shared by several objects get a name, so that the sharing shows
  let nb = 0;
  for (const c of p.calls) {
    const simple = (uses.get(c) ?? 0) <= 1 && !c.state.length && !c.items.length && !c.pairs.length && c !== p.result && c.fn.k === 'global' && ['data', 'library'].includes(riskOf(c.fn.mod, c.fn.name));
    if (simple) continue;
    const id = `v${++nb}`, text = `${expr(c.fn, v)}${argText(c, v)}`;
    out.push(`${id} = ${text}`);
    v.name.set(c, id);
    if (c.raw) out.push(`# ${plural(c.raw.bytes, 'byte')} of values at file:0x${c.raw.off.toString(16)}`);
    if (c.items.length) out.push(`${id}.extend([${c.items.map((x) => expr(x, v)).join(', ')}])`);
    for (const [k, x] of c.pairs) out.push(`${id}[${expr(k, v)}] = ${expr(x, v)}`);
    for (const s of c.state) out.push(`${id}.__setstate__(${expr(s, v)})`);
  }
  out.push(`result = ${expr(p.result, v)}`);
  return out.join('\n');
}
/** Listing in the manner of pickletools. */
export function pickleListing(b: Buffer, start = 0): string[] {
  const out: string[] = [];
  let depth = 0, memo = 0;
  let jumps: PickleProgram['jumps'] = [];
  try { jumps = readPickle(b, start).jumps; } catch { /* listed up to the damage */ }
  let p = start;
  for (;;) {
    let next = -1;
    try {
      for (const i of pickleOps(b, p)) {
        if (i.op !== 'MARK' && /^(POP_MARK|LIST|TUPLE|DICT|FROZENSET|APPENDS|ADDITEMS|SETITEMS|INST|OBJ)$/.test(i.op)) depth = Math.max(0, depth - 1);
        const a = i.data ? (/UNICODE/.test(i.op) ? pyStr(cutText(i.data.toString('utf8'), 4000)) : pyBytes(i.data, 200)) : i.text2 !== undefined ? `'${i.text} ${i.text2}'` : i.text ?? i.big?.toString() ?? (i.num !== undefined ? String(i.num) : i.op === 'MEMOIZE' ? `(as ${memo++})` : '');
        out.push(`${String(i.pos).padStart(6)}: ${'  '.repeat(Math.min(depth, 30))}${i.op}${a ? ` ${a}` : ''}`);
        if (i.op === 'MARK') depth++;
        const j = jumps.find((q) => (i.op === 'BUILD' ? q.at === i.end : i.op === 'STOP' && q.bytes === undefined && q.to === i.end));
        if (j && i.op === 'STOP') { next = i.end; break; } // end of a nested pickle: the outer one goes on
        if (j) { out.push(j.bytes === undefined ? `${String(i.end).padStart(6)}: (nested pickle: the values of an array of objects)` : `${String(j.to - j.bytes).padStart(6)}: (${plural(j.bytes, 'byte')} of array values)`); if (j.bytes !== undefined) { next = j.to; break; } }
      }
    } catch (e: any) { out.push(`(${e.message})`); return out; }
    if (next < 0 || next >= b.length) return out;
    p = next;
  }
}

// ---------- Tensors and plain value ----------
export interface TensorRow { name: string; dims: string; type: string; values: number; storage?: string; bytes?: number; offset?: number }
const STORAGE: Record<string, [string, number]> = { Float: ['float32', 4], Double: ['float64', 8], Half: ['float16', 2], BFloat16: ['bfloat16', 2], Long: ['int64', 8], Int: ['int32', 4], Short: ['int16', 2], Char: ['int8', 1], Byte: ['uint8', 1], Bool: ['bool', 1], ComplexFloat: ['complex64', 8], ComplexDouble: ['complex128', 16], QInt8: ['qint8', 1], QUInt8: ['quint8', 1], QInt32: ['qint32', 4], Untyped: ['bytes', 1] };
/** A torch tensor described by its rebuilding call, or null. */
function torchTensor(n: Node): Omit<TensorRow, 'name'> | null {
  const param = callOf(n, /^torch\._utils\._rebuild_parameter(_with_state)?$/), typed = callOf(n, /^torch\._tensor\._rebuild_from_type_v2$/), t0 = callOf(n, /^torch\._utils\._rebuild_(tensor(_v2|_v3)?|qtensor|sparse_tensor|device_tensor\w*|meta_tensor\w*|nested_tensor|wrapper_subclass)$/);
  if (param) return torchTensor(tupleOf(param.args)[0] ?? { k: 'missing' });
  if (typed) { const a = tupleOf(typed.args); return a[0] ? torchTensor({ ...typed, fn: a[0], args: a[2] ?? { k: 'tuple', items: [] } }) : null; }
  if (!t0) return null;
  const a = tupleOf(t0.args), st = a[0]?.k === 'pers' ? tupleOf(a[0].id) : [], cls = st[1]?.k === 'global' ? st[1].name.replace(/Storage$/, '') : '', dt = a.find((x) => x.k === 'global' && /^torch$/.test(x.mod) && !/Storage$/.test(x.name)), t = STORAGE[cls] ?? ['?', 0];
  const dims = tupleOf(a[2]).map((x) => asNum(x) ?? 0), values = dims.reduce((x, y) => x * y, 1);
  return { dims: dims.join('×') || 'scalar', type: dt?.k === 'global' ? dt.name : t[0], values, storage: asStr(st[2]) ?? undefined, bytes: t[1] ? values * t[1] : undefined, offset: asNum(a[1]) ?? undefined };
}
/** A numpy array or scalar described by its rebuilding call, or null. */
function npArray(n: Node): Omit<TensorRow, 'name'> | null {
  const rec = callOf(n, /^numpy\.(_?core\.)multiarray\._reconstruct$/), fb = callOf(n, /^numpy\.(_?core\.)numeric\._frombuffer$/), jl = callOf(n, /(^|\.)joblib\.numpy_pickle\.NumpyArrayWrapper$/);
  if (rec) { const s = tupleOf(rec.state[0]); if (s.length < 4) return null; const dims = tupleOf(s[1]).map((x) => asNum(x) ?? 0), t = npType(s[2]), values = dims.reduce((x, y) => x * y, 1); return { dims: dims.join('×') || 'scalar', type: t?.name ?? '?', values, bytes: t?.width ? values * t.width : undefined }; }
  if (fb) { const a = tupleOf(fb.args), dims = tupleOf(a[2]).map((x) => asNum(x) ?? 0), t = npType(a[1]), values = dims.reduce((x, y) => x * y, 1); return { dims: dims.join('×') || 'scalar', type: t?.name ?? '?', values, bytes: t?.width ? values * t.width : undefined }; }
  if (jl) { const s = jl.state[0], dims = tupleOf(dictGet(s, 'shape')).map((x) => asNum(x) ?? 0), t = npType(dictGet(s, 'dtype')), values = dims.reduce((x, y) => x * y, 1); return { dims: dims.join('×') || 'scalar', type: t?.name ?? '?', values, bytes: jl.raw?.bytes, offset: jl.raw?.off }; }
  return null;
}
const keyText = (n: Node): string => (n.k === 'str' ? n.v : n.k === 'num' ? String(n.v) : cutText(expr(n), 80));
/** Every tensor and array of an object, with its path. */
export function pickleTensors(root: Node, max = 1_000_000): TensorRow[] {
  const out: TensorRow[] = [], open = new Set<Node>();
  const go = (n: Node, path: string, depth: number): void => {
    if (out.length >= max || depth > 60 || open.has(n)) return;
    const t = torchTensor(n) ?? npArray(n);
    if (t) { out.push({ name: path || '(root)', ...t }); return; }
    open.add(n);
    const at = (k: string) => (path ? `${path}.${k}` : k);
    if (isSeq(n)) n.items.forEach((x, i) => go(x, at(String(i)), depth + 1));
    else if (n.k === 'dict') for (const [k, x] of n.pairs) go(x, at(keyText(k)), depth + 1);
    else if (n.k === 'call') { n.items.forEach((x, i) => go(x, at(String(i)), depth + 1)); for (const [k, x] of n.pairs) go(x, at(keyText(k)), depth + 1); for (const s of n.state) go(s, path, depth + 1); if (n.args.k === 'tuple') n.args.items.forEach((x, i) => { if (x.k !== 'str' && x.k !== 'num') go(x, n.args.k === 'tuple' && n.args.items.length === 1 ? path : at(`arg${i}`), depth + 1); }); }
    open.delete(n);
  };
  go(root, '', 0);
  return out;
}
/** The object as plain data: classes named, arrays and tensors described, lists cut with the count of what is left out. */
export function picklePlain(root: Node, o: { depth?: number; items?: number; text?: number } = {}): any {
  const D = o.depth ?? 8, M = o.items ?? 50, T = o.text ?? 400, open = new Set<Node>();
  const list = (l: Node[], d: number): any[] => { const r = l.slice(0, M).map((x) => go(x, d)); if (l.length > M) r.push(`… (+${l.length - M} more)`); return r; };
  const obj = (l: [Node, Node][], d: number): any => { const r: any = {}; for (const [k, x] of l.slice(0, M)) r[keyText(k)] = go(x, d); if (l.length > M) r['…'] = `+${l.length - M} more`; return r; };
  const go = (n: Node, d: number): any => {
    switch (n.k) {
      case 'num': return typeof n.v === 'bigint' ? String(n.v) : n.v;
      case 'str': return cutText(n.v, T);
      case 'bytes': case 'bytearray': return n.v.length > 64 ? `(${plural(n.v.length, 'byte')})` : pyBytes(n.v, 64);
      case 'none': return null;
      case 'bool': return n.v;
      case 'global': return `<${full(n)}>`;
      case 'ext': return `<extension ${n.code}>`;
      case 'buffer': return '<out-of-band buffer>';
      case 'missing': return '<nothing>';
    }
    if (open.has(n)) return '<itself>';
    if (d > D) return `<${n.k === 'call' ? expr(n.fn) : n.k}: deeper than ${D} levels>`;
    open.add(n);
    try {
      if (isSeq(n)) return list(n.items, d + 1);
      if (n.k === 'dict') return obj(n.pairs, d + 1);
      if (n.k === 'pers') return `<persistent ${cutText(expr(n.id), 200)}>`;
      const t = torchTensor(n), a = t ? null : npArray(n);
      if (t) return `<tensor ${t.type}[${t.dims}]${t.storage !== undefined ? ` in storage ${t.storage}` : ''}>`;
      if (a) return `<array ${a.type}[${a.dims}]>`;
      if (callOf(n, /^collections\.(OrderedDict|defaultdict|Counter)$/) && !n.state.length) return obj(n.pairs, d + 1);
      const rebuilt = callOf(n, /^copyreg\._reconstructor$/);
      if (callOf(n, /^numpy\.(_?core\.)multiarray\.scalar$/)) { const l = tupleOf(n.args), ty = npType(l[0]), v = l[1]; if (v?.k === 'bytes' && ty) { const x = scalar(v.v, ty.name); if (x !== undefined) return x; } return `<${ty?.name ?? 'numpy scalar'}>`; }
      if (callOf(n, /^_codecs\.encode$/)) { const l = tupleOf(n.args), s = asStr(l[0]); if (s !== null) { const raw = Buffer.from(s, 'latin1'); return raw.length > 64 ? `(${plural(raw.length, 'byte')})` : pyBytes(raw, 64); } }
      if (callOf(n, /^datetime\.datetime$/)) { const x = tupleOf(n.args)[0], raw = x?.k === 'bytes' ? x.v : x?.k === 'str' ? Buffer.from(x.v, 'latin1') : null; if (raw?.length === 10) { const two = (i: number) => String(raw[i]).padStart(2, '0'); return `${raw.readUInt16BE(0)}-${two(2).replace(/^\d+$/, (m) => String(Number(m) & 127).padStart(2, '0'))}-${two(3)} ${two(4)}:${two(5)}:${two(6)}`; } }
      const r: any = { class: expr(rebuilt ? tupleOf(n.args)[0] ?? n.fn : n.fn) }, args = n.args.k === 'tuple' ? n.args.items : [n.args];
      if (args.length && !rebuilt) r.arguments = list(args, d + 1);
      if (n.kw) r.keywords = go(n.kw, d + 1);
      if (n.items.length) r.items = list(n.items, d + 1);
      if (n.pairs.length) r.entries = obj(n.pairs, d + 1);
      for (const s of n.state) r.state = go(s, d + 1);
      return r;
    } finally { open.delete(n); }
  };
  return go(root, 0);
}
function scalar(b: Buffer, t: string): any { try { switch (t) { case 'float64': return b.readDoubleLE(0); case 'float32': return b.readFloatLE(0); case 'int64': return Number(b.readBigInt64LE(0)); case 'int32': return b.readInt32LE(0); case 'int16': return b.readInt16LE(0); case 'int8': return b.readInt8(0); case 'uint8': return b[0]; case 'bool': return b[0] !== 0; case 'uint32': return b.readUInt32LE(0); case 'uint64': return String(b.readBigUInt64LE(0)); } } catch { /* other size */ } return undefined; }

// ---------- Python code carried by the pickle ----------
/** The constructor of code objects, under the names that pickle, cloudpickle and dill give it. */
const isCodeType = (n: Node): boolean => (n.k === 'global' && /^(types\.CodeType|builtins\.code|dill\._dill\._create_code|cloudpickle\.cloudpickle\._make_code)$|(^|\.)cloudpickle(_fast)?\.CodeType$/.test(modern(n.mod, n.name))) || (n.k === 'call' && n.fn.k === 'global' && /\.(_builtin_type|_load_type)$/.test(full(n.fn)) && /^Code(Type)?$/.test(asStr(tupleOf(n.args)[0]) ?? ''));
function codeOf(n: CallNode, depth = 0): { raw: RawCode; shape: '2' | '3.0' | '3.8' | '3.11' } | null {
  let a = tupleOf(n.args);
  if (a[0]?.k === 'bytes' || a[0]?.k === 'str') a = a.slice(1); // dill puts the old line table first
  const shape = a.length >= 18 ? '3.11' : a.length === 16 ? '3.8' : a.length === 15 ? '3.0' : a.length >= 12 && a.length <= 14 ? '2' : null;
  if (!shape || depth > 40) return null;
  const buf = (x: Node | undefined): Buffer => (x?.k === 'bytes' ? x.v : x?.k === 'str' ? Buffer.from(x.v, 'latin1') : callOf(x, /^_codecs\.encode$/) ? Buffer.from(asStr(tupleOf((x as CallNode).args)[0]) ?? '', 'latin1') : Buffer.alloc(0));
  const cst = (x: Node): any => { switch (x.k) { case 'num': return x.float ? CONST.float(Number(x.v)) : x.v; case 'str': return x.v; case 'bytes': return shape === '2' ? x.v.toString('latin1') : CONST.bytes(x.v); case 'none': return null; case 'bool': return x.v; case 'tuple': return CONST.tuple(x.items.map(cst)); case 'frozenset': case 'set': return CONST.set(x.items.map(cst)); case 'call': { if (isCodeType(x.fn)) return codeOf(x, depth + 1)?.raw ?? null; return callOf(x, /^_codecs\.encode$/) ? CONST.bytes(buf(x)) : null; } default: return null; } };
  const N = (i: number) => asNum(a[i]) ?? 0, S = (i: number) => asStr(a[i]) ?? '', L = (i: number) => tupleOf(a[i]).map((x) => asStr(x) ?? '?'), C = (i: number) => tupleOf(a[i]).map(cst);
  const o = shape === '2' ? 0 : shape === '3.0' ? 1 : 2; // positional-only and keyword-only counts
  const r: RawCode = { argcount: N(0), posonly: o === 2 ? N(1) : 0, kwonly: o ? N(o) : 0, nlocals: N(o + 1), stack: N(o + 2), flags: N(o + 3), code: buf(a[o + 4]), consts: C(o + 5), names: L(o + 6), varnames: L(o + 7), filename: S(o + 8), name: S(o + 9), line: 0, lnotab: Buffer.alloc(0), freevars: [], cellvars: [] };
  let q = o + 10;
  if (shape === '3.11') r.qualname = S(q++);
  r.line = N(q++); r.lnotab = buf(a[q++]);
  if (shape === '3.11') r.exc = buf(a[q++]);
  r.freevars = L(q++); r.cellvars = L(q);
  return r.code.length ? { raw: r, shape } : null;
}
/** The Python functions hidden in a pickle (cloudpickle, dill, marshal), rebuilt as source. */
export function codesOf(list: PickleProgram[]): { name: string; text: string }[] {
  const out: { name: string; text: string }[] = [];
  for (const p of list) {
    const inner = new Set<Node>();
    for (const c of p.calls) if (isCodeType(c.fn)) for (const k of kids(c.args)) if (k.k === 'tuple') for (const x of k.items) inner.add(x);
    for (const c of p.calls) {
      if (isCodeType(c.fn)) {
        if (inner.has(c)) continue; // shown with the function that contains it
        const r = codeOf(c), s = r ? rawSource(r.raw, r.shape) : null;
        out.push({ name: r?.raw.qualname ?? r?.raw.name ?? `code at 0x${c.pos.toString(16)}`, text: s ? `# Python ${s.ver} bytecode${r!.raw.filename ? `, ${r!.raw.filename}:${r!.raw.line}` : ''}\n${s.source}` : `# code object not rebuilt: ${cutText(argText(c), 1000)}` });
      }
      const m = callOf(c, /^marshal\.loads$/), b = m ? tupleOf(m.args)[0] : undefined;
      if (b?.k === 'bytes') { const s = marshalSource(b.v); out.push({ name: s?.code.name ?? 'marshal', text: s ? `# Python ${s.ver} bytecode (marshal.loads)\n${s.source}` : `# marshal of an unread version, ${plural(b.v.length, 'byte')}` }); }
    }
  }
  return out;
}

const TORCH_MAGIC = 0x1950a86a20f9469cfc6cn;
/** Overview of a pickle file: protocol, what it contains, what it calls. */
export function pickleInfo(b: Buffer): any {
  const all = pickles(b), l = all.list, j = judge(l), legacy = l[0]?.result.k === 'num' && BigInt(l[0].result.v) === TORCH_MAGIC;
  const main = legacy && l[3] ? l[3] : l[l.length > 1 && !legacy ? 0 : legacy ? Math.min(3, l.length - 1) : 0], ts = pickleTensors(main.result);
  return {
    format: legacy ? 'PyTorch model (format before 1.6: a suite of pickles followed by the weights)' : `Python pickle, protocol ${Math.max(...l.map((x) => x.protocol))}`,
    pickles: l.length, instructions: l.reduce((s, x) => s + x.ops, 0), verdict: j.verdict,
    ...(ts.length ? { tensors: ts.length, values: ts.reduce((s, x) => s + x.values, 0) } : {}),
    imports: j.imports, ...(j.calls.length ? { calls: j.calls } : {}),
    ...(all.rest < b.length ? { after: `${plural(b.length - all.rest, 'byte')} after the last pickle, from 0x${all.rest.toString(16)}${legacy ? ' (weights)' : ''}` } : {}),
    ...(all.error ? { damaged: all.error } : {}),
    ...(l.some((x) => x.anomalies.length) ? { anomalies: l.flatMap((x) => x.anomalies) } : {}),
    content: picklePlain(main.result),
  };
}
export const isTorchLegacy = (l: PickleProgram[]): boolean => l[0]?.result.k === 'num' && BigInt(l[0].result.v) === TORCH_MAGIC;
