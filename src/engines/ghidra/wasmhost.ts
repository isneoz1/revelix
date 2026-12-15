// Minimal, sandboxed host for the Ghidra decompiler compiled to WebAssembly.
// The module only has access to a read-only virtual file system, to a
// synchronous standard input and to a captured output: no disk, no network, no process.
import { invokeBridge, type Invoke } from './invoke.ts';

/** `wide`: file addressed like memory, up to 2^64 (kernels run at 0xffff…). Positions are then exact big integers. */
export interface VFile { size: number; read(off: number, len: number): Uint8Array; wide?: ((off: bigint, len: number) => Uint8Array) | null }
export interface HostOptions {
  files: Map<string, VFile | Uint8Array>;
  /** Called when the console waits for a command. `null` = end of the streams. */
  stdin: () => string | null;
  stdout: (text: string) => void;
  stderr?: (text: string) => void;
}

const asFile = (f: VFile | Uint8Array): VFile =>
  f instanceof Uint8Array ? { size: f.length, read: (o, l) => f.subarray(o, Math.min(f.length, o + l)) } : f;

class ExitSignal { code: number; constructor(code: number) { this.code = code; } }

export class GhidraHost {
  readonly instance: WebAssembly.Instance;
  #ex: any;
  #mem: WebAssembly.Memory;
  #u8!: Uint8Array;
  #dv!: DataView;
  #opts: HostOptions;
  #fds = new Map<number, { file?: VFile; dir?: string[]; pos: number; path: string; /** position in a wide file, and whether its end was asked */ at?: bigint; end?: boolean }>();
  #nextFd = 10;
  #inBuf: Uint8Array = new Uint8Array(0);
  #decOut = new TextDecoder();
  #decErr = new TextDecoder();
  #bridge: Invoke | null = null;

  constructor(module: WebAssembly.Module, opts: HostOptions) {
    this.#opts = opts;
    this.instance = new WebAssembly.Instance(module, this.#imports(module));
    this.#ex = this.instance.exports;
    this.#bridge?.attach(this.#ex);
    this.#mem = this.#ex.memory;
    this.#refresh();
    this.#ex.__wasm_call_ctors();
  }

  #refresh() { this.#u8 = new Uint8Array(this.#mem.buffer); this.#dv = new DataView(this.#mem.buffer); }

  /** Starts the console (`main`). Blocks until the end of the input stream. */
  run(args: string[]): number {
    const enc = new TextEncoder();
    const all = ['rea', ...args];
    const ptrs = all.map((a) => {
      const b = enc.encode(a + '\0');
      const p = this.#ex.malloc(b.length);
      this.#refresh();
      this.#u8.set(b, p);
      return p;
    });
    const argv = this.#ex.malloc((ptrs.length + 1) * 4);
    this.#refresh();
    ptrs.forEach((p, i) => this.#dv.setUint32(argv + i * 4, p, true));
    this.#dv.setUint32(argv + ptrs.length * 4, 0, true);
    try { return this.#ex.__main_argc_argv(all.length, argv); } catch (e) { if (e instanceof ExitSignal) return e.code; throw e; }
  }

  get memoryBytes() { return this.#mem.buffer.byteLength; }

  #str(p: number): string {
    let e = p;
    const u8 = this.#u8;
    while (u8[e]) e++;
    return new TextDecoder().decode(u8.subarray(p, e));
  }

  #resolve(path: string): string {
    const parts: string[] = [];
    for (const s of path.split('/')) { if (!s || s === '.') continue; if (s === '..') parts.pop(); else parts.push(s); }
    return '/' + parts.join('/');
  }

  #imports(module: WebAssembly.Module): WebAssembly.Imports {
    let exceptionLast = 0, uncaught = 0, cxx = false;
    const raise = (p: number): never => { cxx = true; throw p; };
    const caught: number[] = [];
    const tbl: any[] = [];
    const self = this;
    const info = {
      type: (p: number) => self.#dv.getUint32(p - 24 + 4, true),
      init(p: number, type: number, d: number) { self.#dv.setUint32(p - 24 + 16, 0, true); self.#dv.setUint32(p - 24 + 4, type, true); self.#dv.setUint32(p - 24 + 8, d, true); },
    };
    const chk = () => { if (self.#u8.buffer !== self.#mem.buffer) self.#refresh(); };
    const find = (args: number[]): number => {
      chk();
      const thrown = exceptionLast;
      if (!thrown) { self.#ex._emscripten_tempret_set(0); return 0; }
      self.#dv.setUint32(thrown - 24 + 16, thrown, true);
      const type = info.type(thrown);
      if (!type) { self.#ex._emscripten_tempret_set(0); return thrown; }
      for (const c of args) {
        if (c === 0 || c === type) break;
        if (self.#ex.__cxa_can_catch(c, type, thrown - 24 + 16)) { self.#ex._emscripten_tempret_set(c); return thrown; }
      }
      self.#ex._emscripten_tempret_set(type);
      return thrown;
    };
    const ERR = { NOENT: -44, BADF: -8 };
    const env: Record<string, any> = {
      __cxa_throw(p: number, type: number, d: number) { chk(); info.init(p, type, d); exceptionLast = p; uncaught++; raise(p); },
      __cxa_begin_catch(p: number) {
        chk();
        if (!self.#u8[p - 24 + 12]) { self.#u8[p - 24 + 12] = 1; uncaught--; }
        self.#u8[p - 24 + 13] = 0;
        caught.push(p);
        self.#ex.__cxa_increment_exception_refcount(p);
        return self.#ex.__cxa_get_exception_ptr(p);
      },
      __cxa_end_catch() { self.#ex.setThrew(0, 0); const p = caught.pop()!; self.#ex.__cxa_decrement_exception_refcount(p); exceptionLast = 0; },
      __cxa_rethrow() {
        chk();
        const p = caught.pop()!;
        if (!self.#u8[p - 24 + 13]) { caught.push(p); self.#u8[p - 24 + 13] = 1; self.#u8[p - 24 + 12] = 0; uncaught++; }
        exceptionLast = p;
        raise(p);
      },
      __resumeException(p: number) { if (!exceptionLast) exceptionLast = p; raise(exceptionLast); },
      __cxa_uncaught_exceptions: () => uncaught,
      llvm_eh_typeid_for: (t: number) => t,
      exit(code: number) { throw new ExitSignal(code); },
      _abort_js() { throw new Error('The decompiler aborted its execution (abort)'); },
      _tzset_js(tz: number, dl: number) { chk(); self.#dv.setInt32(tz, 0, true); self.#dv.setInt32(dl, 0, true); },
      emscripten_resize_heap(req: number) {
        req >>>= 0;
        const cur = self.#mem.buffer.byteLength;
        const want = Math.min(0xffff0000, Math.max(req, cur * 1.5, cur + (64 << 20)));
        try { self.#mem.grow(Math.ceil((want - cur) / 65536)); self.#refresh(); return 1; } catch {
          try { self.#mem.grow(Math.ceil((req - cur) / 65536)); self.#refresh(); return 1; } catch { return 0; }
        }
      },
      __syscall_getcwd(buf: number, _size: number) { chk(); self.#u8[buf] = 0x2f; self.#u8[buf + 1] = 0; return 2; },
      __syscall_openat(_dir: number, path: number, _flags: number) {
        chk();
        const p = self.#resolve(self.#str(path));
        const f = self.#opts.files.get(p);
        const fd = self.#nextFd++;
        if (f) { self.#fds.set(fd, { file: asFile(f), pos: 0, path: p }); return fd; }
        const prefix = p === '/' ? '/' : p + '/';
        const names = new Set<string>();
        for (const k of self.#opts.files.keys()) if (k.startsWith(prefix)) names.add(k.slice(prefix.length).split('/')[0] + (k.slice(prefix.length).includes('/') ? '/' : ''));
        if (!names.size) return ERR.NOENT;
        self.#fds.set(fd, { dir: [...names], pos: 0, path: p });
        return fd;
      },
      __syscall_getdents64(fd: number, dirp: number, count: number) {
        chk();
        const d = self.#fds.get(fd);
        if (!d?.dir) return ERR.BADF;
        let off = 0;
        const enc = new TextEncoder();
        while (d.pos < d.dir.length && off + 280 <= count) {
          let n = d.dir[d.pos];
          const isDir = n.endsWith('/');
          if (isDir) n = n.slice(0, -1);
          self.#dv.setBigUint64(dirp + off, BigInt(d.pos + 1), true);
          self.#dv.setBigInt64(dirp + off + 8, BigInt((d.pos + 1) * 280), true);
          self.#dv.setUint16(dirp + off + 16, 280, true);
          self.#u8[dirp + off + 18] = isDir ? 4 : 8;
          const b = enc.encode(n).subarray(0, 255);
          self.#u8.set(b, dirp + off + 19);
          self.#u8[dirp + off + 19 + b.length] = 0;
          off += 280;
          d.pos++;
        }
        return off;
      },
      __syscall_fcntl64: () => 0,
      __syscall_ioctl: () => -59,
    };
    const wasi: Record<string, any> = {
      clock_time_get(_id: number, _p: bigint, out: number) { chk(); self.#dv.setBigUint64(out, BigInt(Date.now()) * 1000000n, true); return 0; },
      environ_sizes_get(c: number, s: number) { chk(); self.#dv.setUint32(c, 0, true); self.#dv.setUint32(s, 0, true); return 0; },
      environ_get: () => 0,
      fd_close(fd: number) { self.#fds.delete(fd); return 0; },
      fd_seek(fd: number, off: bigint, whence: number, out: number) {
        chk();
        const d = self.#fds.get(fd);
        if (!d?.file) return 70;
        if (d.file.wide) {
          // The C library refuses negative positions and takes -1 for an error. The position given back is therefore
          // always positive, except just after a jump to the end: the decompiler then keeps “unknown size”, and every
          // 64-bit address is inside the file.
          let back = 0x7fffffffffffffffn;
          if (whence === 2) d.end = true; else if (whence === 1 && d.end && off === 0n) back = 0xfffffffffffffffen;
          else { d.end = false; d.at = BigInt.asUintN(64, (whence === 0 ? 0n : d.at ?? 0n) + off); back &= d.at; }
          self.#dv.setBigUint64(out, back, true);
          return 0;
        }
        const base = whence === 0 ? 0 : whence === 1 ? d.pos : d.file.size;
        d.pos = base + Number(off);
        self.#dv.setBigUint64(out, BigInt(d.pos), true);
        return 0;
      },
      fd_read(fd: number, iov: number, cnt: number, out: number) {
        chk();
        let total = 0;
        if (fd === 0) {
          if (!self.#inBuf.length) {
            const line = self.#opts.stdin();
            chk();
            self.#inBuf = line === null ? new Uint8Array(0) : new TextEncoder().encode(line);
          }
          for (let i = 0; i < cnt && self.#inBuf.length; i++) {
            const p = self.#dv.getUint32(iov + i * 8, true), l = self.#dv.getUint32(iov + i * 8 + 4, true);
            const n = Math.min(l, self.#inBuf.length);
            self.#u8.set(self.#inBuf.subarray(0, n), p);
            self.#inBuf = self.#inBuf.subarray(n);
            total += n;
          }
        } else {
          const d = self.#fds.get(fd);
          if (!d?.file) return 8;
          for (let i = 0; i < cnt; i++) {
            const p = self.#dv.getUint32(iov + i * 8, true), l = self.#dv.getUint32(iov + i * 8 + 4, true);
            if (d.file.wide) { if (!l) continue; self.#u8.set(d.file.wide(d.at ?? 0n, l), p); d.at = BigInt.asUintN(64, (d.at ?? 0n) + BigInt(l)); total += l; continue; }
            const n = Math.max(0, Math.min(l, d.file.size - d.pos));
            if (!n) break;
            const b = d.file.read(d.pos, n);
            self.#u8.set(b, p);
            d.pos += b.length;
            total += b.length;
            if (b.length < l) break;
          }
        }
        self.#dv.setUint32(out, total, true);
        return 0;
      },
      fd_write(fd: number, iov: number, cnt: number, out: number) {
        chk();
        let total = 0;
        for (let i = 0; i < cnt; i++) {
          const p = self.#dv.getUint32(iov + i * 8, true), l = self.#dv.getUint32(iov + i * 8 + 4, true);
          if (l) {
            const bytes = self.#u8.subarray(p, p + l);
            if (fd === 2) (self.#opts.stderr ?? self.#opts.stdout)(self.#decErr.decode(bytes, { stream: true }));
            else self.#opts.stdout(self.#decOut.decode(bytes, { stream: true }));
          }
          total += l;
        }
        self.#dv.setUint32(out, total, true);
        return 0;
      },
    };
    const imports = WebAssembly.Module.imports(module);
    this.#bridge = invokeBridge(imports.filter((i) => i.module === 'env' && i.name.startsWith('invoke_')).map((i) => i.name), () => { const r = cxx; cxx = false; return r ? 1 : 0; });
    if (this.#bridge) Object.assign(env, this.#bridge.exports);
    for (const imp of imports) {
      if (imp.module === 'env' && imp.name.startsWith('invoke_') && !env[imp.name]) {
        const sig = imp.name.slice(7);
        const dead: any = sig[0] === 'j' ? 0n : sig[0] === 'v' ? undefined : 0;
        const fn = (i: number) => (tbl[i] ??= self.#ex.__indirect_function_table.get(i));
        const fail = (sp: number, e: any) => { self.#ex._emscripten_stack_restore(sp); if (typeof e !== 'number') throw e; cxx = false; self.#ex.setThrew(1, 0); return dead; };
        const n = sig.length - 1;
        const sp = () => self.#ex.emscripten_stack_get_current();
        env[imp.name] =
          n === 0 ? (i: number) => { const s = sp(); try { return fn(i)(); } catch (e) { return fail(s, e); } }
          : n === 1 ? (i: number, a: any) => { const s = sp(); try { return fn(i)(a); } catch (e) { return fail(s, e); } }
          : n === 2 ? (i: number, a: any, b: any) => { const s = sp(); try { return fn(i)(a, b); } catch (e) { return fail(s, e); } }
          : n === 3 ? (i: number, a: any, b: any, c: any) => { const s = sp(); try { return fn(i)(a, b, c); } catch (e) { return fail(s, e); } }
          : n === 4 ? (i: number, a: any, b: any, c: any, d: any) => { const s = sp(); try { return fn(i)(a, b, c, d); } catch (e) { return fail(s, e); } }
          : n === 5 ? (i: number, a: any, b: any, c: any, d: any, e5: any) => { const s = sp(); try { return fn(i)(a, b, c, d, e5); } catch (e) { return fail(s, e); } }
          : (i: number, ...a: any[]) => { const s = sp(); try { return fn(i)(...a); } catch (e) { return fail(s, e); } };
      }
      if (imp.module === 'env' && imp.name.startsWith('__cxa_find_matching_catch_')) env[imp.name] = (...a: number[]) => find(a);
      const bag = imp.module === 'env' ? env : wasi;
      if (!bag[imp.name]) bag[imp.name] = () => { throw new Error(`WASM import not provided: ${imp.module}.${imp.name}`); };
    }
    return { env, wasi_snapshot_preview1: wasi };
  }
}
