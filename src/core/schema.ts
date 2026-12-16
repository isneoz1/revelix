// Mini schema builder: JSON Schema for MCP, validation and conversion for the CLI.

export interface Field {
  type: 'string' | 'number' | 'integer' | 'boolean' | 'array' | 'object' | 'any';
  desc: string;
  enum?: readonly string[];
  def?: any;
  opt: boolean;
  items?: Field;
  props?: Record<string, Field>;
  min?: number;
  max?: number;
  alias?: string[];
}
type Opts = Partial<Pick<Field, 'def' | 'min' | 'max' | 'alias'>> & { req?: boolean };
const mk = (type: Field['type'], desc: string, o: Opts = {}, extra: Partial<Field> = {}): Field => ({ type, desc, opt: !o.req, def: o.def, min: o.min, max: o.max, alias: o.alias, ...extra });

export const t = {
  str: (desc: string, o?: Opts) => mk('string', desc, o),
  req: (desc: string, o?: Opts) => mk('string', desc, { ...o, req: true }),
  int: (desc: string, o?: Opts) => mk('integer', desc, o),
  num: (desc: string, o?: Opts) => mk('number', desc, o),
  bool: (desc: string, o?: Opts) => mk('boolean', desc, o),
  oneOf: (vals: readonly string[], desc: string, o?: Opts) => mk('string', desc, o, { enum: vals }),
  arr: (items: Field, desc: string, o?: Opts) => mk('array', desc, o, { items }),
  strs: (desc: string, o?: Opts) => mk('array', desc, o, { items: mk('string', '') }),
  obj: (props: Record<string, Field>, desc: string, o?: Opts) => mk('object', desc, o, { props }),
  any: (desc: string, o?: Opts) => mk('any', desc, o),
};

export function toJsonSchema(props: Record<string, Field>): any {
  const conv = (f: Field): any => {
    const r: any = f.type === 'any' ? {} : { type: f.type };
    if (f.desc) r.description = f.desc;
    if (f.enum) r.enum = f.enum;
    if (f.def !== undefined) r.default = f.def;
    if (f.min !== undefined) r.minimum = f.min;
    if (f.max !== undefined) r.maximum = f.max;
    if (f.items) r.items = conv(f.items);
    if (f.props) Object.assign(r, toJsonSchema(f.props));
    return r;
  };
  const properties: any = {}, required: string[] = [];
  for (const [k, f] of Object.entries(props)) { properties[k] = conv(f); if (!f.opt) required.push(k); }
  return { type: 'object', properties, ...(required.length ? { required } : {}), additionalProperties: false };
}

export class InputError extends Error {}
/** A tool made for native code was called on something else: the registry hands the question to the tool of that format. */
export class NotNative extends InputError {}

function dist(a: string, b: string): number {
  const d = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) { let p = d[0]; d[0] = i; for (let j = 1; j <= b.length; j++) { const x = d[j]; d[j] = Math.min(d[j] + 1, d[j - 1] + 1, p + (a[i - 1] === b[j - 1] ? 0 : 1)); p = x; } }
  return d[b.length];
}
export function closest(q: string, names: Iterable<string>, max = 3): string | undefined {
  let best: string | undefined, bd = max + 1;
  for (const n of names) { const d = dist(q.toLowerCase(), n.toLowerCase()); if (d < bd) { bd = d; best = n; } }
  return best;
}

/** Validates and converts arguments. Throws InputError with a usable message. */
export function validate(props: Record<string, Field>, input: any): any {
  if (input === undefined || input === null) input = {};
  if (typeof input !== 'object' || Array.isArray(input)) throw new InputError('The arguments must form an object.');
  const out: any = {};
  const alias = new Map<string, string>();
  for (const [k, f] of Object.entries(props)) for (const a of f.alias ?? []) alias.set(a, k);
  for (const [k0, v] of Object.entries(input)) {
    const k = props[k0] ? k0 : alias.get(k0) ?? k0;
    const f = props[k];
    if (!f) { const c = closest(k, Object.keys(props)); throw new InputError(`Unknown parameter “${k0}”${c ? `. Did you mean “${c}”?` : `. Accepted parameters: ${Object.keys(props).join(', ') || 'none'}`}`); }
    if (v === undefined || v === null) continue;
    out[k] = coerce(f, v, k);
  }
  for (const [k, f] of Object.entries(props)) {
    if (out[k] === undefined) {
      if (f.def !== undefined) out[k] = f.def;
      else if (!f.opt) throw new InputError(`Missing required parameter: “${k}” (${f.desc})`);
    } else if (!f.opt && f.def === undefined && Array.isArray(out[k]) && !out[k].filter((q: any) => q !== '').length) throw new InputError(`Missing required parameter: “${k}” (${f.desc})`);
  }
  return out;
}
function coerce(f: Field, v: any, k: string): any {
  switch (f.type) {
    case 'any': return v;
    case 'string': {
      const s = typeof v === 'string' ? v : typeof v === 'number' || typeof v === 'bigint' || typeof v === 'boolean' ? String(v) : undefined;
      if (s === undefined) throw new InputError(`“${k}” must be a string.`);
      if (f.enum && !f.enum.includes(s)) { const c = closest(s, f.enum); throw new InputError(`Invalid value for “${k}”: “${s}”. Possible values: ${f.enum.join(', ')}${c ? ` (closest: ${c})` : ''}`); }
      return s;
    }
    case 'integer': case 'number': {
      const n = typeof v === 'number' ? v : typeof v === 'string' && v.trim() ? (/^-?0x[0-9a-f]+$/i.test(v.trim()) ? Number(v.trim().replace(/^-/, '')) * (v.trim().startsWith('-') ? -1 : 1) : Number(v)) : NaN;
      if (!Number.isFinite(n) || (f.type === 'integer' && !Number.isInteger(n))) throw new InputError(`“${k}” must be ${f.type === 'integer' ? 'an integer' : 'a number'}.`);
      if (f.min !== undefined && n < f.min) throw new InputError(`“${k}” must be ≥ ${f.min}.`);
      if (f.max !== undefined && n > f.max) return f.max;
      return n;
    }
    case 'boolean': if (typeof v === 'boolean') return v; if (/^(true|1|yes|on)$/i.test(String(v))) return true; if (/^(false|0|no|off)$/i.test(String(v))) return false; throw new InputError(`“${k}” must be true or false.`);
    case 'array': {
      let a = v;
      if (typeof a === 'string') { try { a = a.trim().startsWith('[') ? JSON.parse(a) : a.split(',').map((x: string) => x.trim()).filter(Boolean); } catch { throw new InputError(`“${k}”: invalid JSON list.`); } }
      if (!Array.isArray(a)) a = [a];
      return f.items ? a.map((x: any, i: number) => coerce(f.items!, x, `${k}[${i}]`)) : a;
    }
    case 'object': { let o = v; if (typeof o === 'string') { try { o = JSON.parse(o); } catch { throw new InputError(`“${k}”: invalid JSON object.`); } } return f.props ? validate(f.props, o) : o; }
  }
}
