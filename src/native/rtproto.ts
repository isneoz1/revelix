// Prototypes known by rule rather than from a header: the mathematics library in every size of number, the routines the
// compilers call for what a processor has no instruction for, the C++ runtime, the unwinder. A library holds hundreds of such
// names, made of a stem and of the size of its numbers (sinf, sinl, sinf32x, __ieee754_sinf128, __muldf3, __fixunsdfdi).

/** What the types of these functions depend on. */
export interface Target { lang: string; os: string; /** Bytes of a pointer. */ psize: number }
/** A declaration in C; the function is called `f` in it when its name is not an identifier. `plain`: its numbers are in general registers whatever the ABI. */
export interface Rule { text: string; plain?: boolean }

// ---------- Mathematics ----------
/** T: the type of the numbers. */
const SHAPES: [string, string][] = [
  ['T (T x)', 'acos acosh asin asinh atan atanh cbrt ceil cos cosh erf erfc exp exp2 exp10 pow10 expm1 fabs floor gamma j0 j1 lgamma log log10 log1p log2 logb nearbyint rint round roundeven significand sin sinh sqrt tan tanh tgamma trunc y0 y1 acospi asinpi atanpi cospi sinpi tanpi exp2m1 exp10m1 logp1 log2p1 log10p1 rsqrt nextup nextdown'],
  ['T (T x, T y)', 'copysign drem fdim fmax fmin fmod hypot nextafter powr remainder scalb fmaximum fminimum fmaximum_num fminimum_num fmaximum_mag fminimum_mag fmaximum_mag_num fminimum_mag_num fmaxmag fminmag pow'],
  ['T (T y, T x)', 'atan2 atan2pi'], ['T (T x, long double y)', 'nexttoward'], ['T (T x, int n)', 'ldexp scalbn'], ['T (T x, long n)', 'scalbln'], ['T (int n, T x)', 'jn yn'], ['T (T x, longlong n)', 'pown compoundn rootn'],
  ['T (T x, int *exp)', 'frexp'], ['T (T x, int *sign)', 'lgamma_r gamma_r'], ['T (T x, T *whole)', 'modf'], ['T (T x, T y, int *quotient)', 'remquo'], ['T (T x, T y, T z)', 'fma'], ['void (T x, T *sine, T *cosine)', 'sincos sincospi'], ['T (const char *tag)', 'nan'],
  ['long (T x)', 'lround lrint llogb'], ['longlong (T x)', 'llround llrint'], ['int (T x)', 'ilogb isnan isinf finite fpclassify signbit issignaling isfinite isnormal isinf_ns'], ['int (T x, T y)', 'iseqsig'],
  ['int (T *result, const T *x)', 'canonicalize'], ['T (const T *x)', 'getpayload'], ['int (T *result, T payload)', 'setpayload setpayloadsig'], ['int (const T *x, const T *y)', 'totalorder totalordermag'],
  // The parts of the historical library (fdlibm)
  ['T (T x, T y, int whole)', 'kernel_sin kernel_tan k_sin k_tan'], ['T (T x, T y)', 'kernel_cos k_cos'], ['int (T x, T *rest)', 'rem_pio2'], ['T (T x, T y, int type)', 'kernel_standard'],
];
const MATHS = new Map(SHAPES.flatMap(([shape, names]) => names.split(' ').map((n): [string, string] => [n, shape])));
/** Versions of a function made for one processor, chosen when the program is loaded. */
const VARIANT = /_(?:fma4?|fma3|sse\d?(?:_?\d)?|avx\d?|avx512\w*|avx2_fma|evex|c|asimd|sve2?|neon|vfpv?\d*|power\d+x?|ppc(?:32|64|xe)?|a2|cell|vis3?b?|niagara\d?|lasx|lsx|lp64d|rvv?|generic|sma|e2k)$/;
/** Suffixes of the sizes, and their types. The standard's _Float64x is the extended format of x86, quadruple precision elsewhere. */
const sizes = (t: Target): [string, string][] => [['ieee128', 'float16'], ['f128', 'float16'], ['f64x', /^(?:x86|68|Coldfire)/i.test(t.lang) ? 'float10' : 'float16'], ['f32x', 'double'], ['f64', 'double'], ['f32', 'float'], ['f16', 'half'], ['', 'double'], ['l', 'long double'], ['f', 'float'], ['d', 'double']];
function maths(name: string, t: Target): string | undefined {
  let n = name; const own = n.startsWith('__'); if (own) n = n.slice(2).replace(/^(?:ieee754r?_|w_|new_|old_|GI_)/, '').replace(/_(?:finite|compat|template|local)$/, '').replace(VARIANT, '');
  const r = n.endsWith('_r') ? '_r' : ''; if (r) n = n.slice(0, -2);
  for (const [s, type] of sizes(t)) if (n.endsWith(s) && (own || (s !== 'd' && s !== 'ieee128'))) { const stem = n.slice(0, n.length - s.length) + r, shape = MATHS.get(stem); if (shape && (own || !/^(?:kernel|k|rem|fpclassify|signbit|issignaling|isfinite|isnormal)(?:_|$)/.test(stem))) return shape.replace(/\bT\b/g, type); }
  // Sums, products… whose result is narrower than the numbers: f32addf64, daddl
  const NARROW: Record<string, string> = { add: 'A x, A y', sub: 'A x, A y', mul: 'A x, A y', div: 'A x, A y', sqrt: 'A x', fma: 'A x, A y, A z' }, m = /^(f\d+x?)(add|sub|mul|div|sqrt|fma)(f\d+x?)$/.exec(n) ?? /^(d)(add|sub|mul|div|sqrt|fma)(l)$/.exec(n), by = Object.fromEntries(sizes(t));
  if (m) { const from = by[m[3]], to = m[1] === 'd' ? 'double' : by[m[1]]; if (from && to) return `${to} (${NARROW[m[2]].replace(/A/g, from)})`; }
  return undefined;
}

// ---------- Floating-point environment ----------
const FENV: Record<string, string> = {
  feclearexcept: 'int (int excepts)', feraiseexcept: 'int (int excepts)', fetestexcept: 'int (int excepts)', fesetround: 'int (int mode)', feenableexcept: 'int (int excepts)', fedisableexcept: 'int (int excepts)', fesetexcept: 'int (int excepts)', fegetround: 'int (void)', fegetexcept: 'int (void)',
  fegetenv: 'int (void *env)', feholdexcept: 'int (void *env)', fesetenv: 'int (const void *env)', feupdateenv: 'int (const void *env)', fegetmode: 'int (void *mode)', fesetmode: 'int (const void *mode)', fegetexceptflag: 'int (void *flags, int excepts)', fesetexceptflag: 'int (const void *flags, int excepts)', fetestexceptflag: 'int (const void *flags, int excepts)',
};

// ---------- C and C++ runtime, unwinder ----------
const RUNTIME: Record<string, string> = {
  __stack_chk_fail_local: 'void (void)', __stack_smash_handler: 'void (const char *function, int damaged)', __chk_fail: 'void (void)', __fortify_fail: 'void (const char *message)', __fortify_chk_fail: 'void (const char *message, uint value)', __libc_fatal: 'void (const char *message)',
  __assert: 'void (const char *file, int line, const char *condition)', __assert2: 'void (const char *file, int line, const char *function, const char *condition)', __assert_func: 'void (const char *file, int line, const char *function, const char *condition)', __assert_rtn: 'void (const char *function, const char *file, int line, const char *condition)', __assert_perror_fail: 'void (int error, const char *file, uint line, const char *function)',
  __errno_location: 'int *(void)', __errno: 'int *(void)', ___errno: 'int *(void)', __error: 'int *(void)', _errno: 'int *(void)',
  _ZSt9terminatev: 'void (void)', _ZSt10unexpectedv: 'void (void)', __clang_call_terminate: 'void (void *exception)', _ZSt17rethrow_exceptionNSt15__exception_ptr13exception_ptrE: 'void (void *exception)', _ZSt18uncaught_exceptionv: 'bool (void)', _ZSt19uncaught_exceptionsv: 'int (void)',
  __cxa_rethrow: 'void (void)', __cxa_call_unexpected: 'void (void *exception)', __cxa_call_terminate: 'void (void *exception)', __cxa_bad_cast: 'void (void)', __cxa_bad_typeid: 'void (void)', __cxa_throw_bad_array_new_length: 'void (void)', __cxa_throw_bad_array_length: 'void (void)', __cxa_get_exception_ptr: 'void *(void *exception)', __cxa_get_globals: 'void *(void)', __cxa_get_globals_fast: 'void *(void)', __cxa_current_exception_type: 'void *(void)', __cxa_current_primary_exception: 'void *(void)', __cxa_init_primary_exception: 'void *(void *object, void *type, void *destructor)', __cxa_allocate_dependent_exception: 'void *(void)', __cxa_free_dependent_exception: 'void (void *exception)', __cxa_rethrow_primary_exception: 'void (void *object)', __cxa_increment_exception_refcount: 'void (void *object)', __cxa_decrement_exception_refcount: 'void (void *object)', __cxa_uncaught_exception: 'bool (void)', __cxa_uncaught_exceptions: 'uint (void)',
  __cxa_guard_abort: 'void (void *guard)', __cxa_thread_atexit: 'int (void *destructor, void *object, void *module)', __cxa_thread_atexit_impl: 'int (void *destructor, void *object, void *module)', __cxa_at_quick_exit: 'int (void *function, void *module)', __cxa_end_cleanup: 'void (void)', __cxa_begin_cleanup: 'bool (void *exception)', __cxa_type_match: 'int (void *exception, const void *type, bool reference, void **object)', __cxa_vec_new: 'void *(size_t count, size_t size, size_t padding, void *constructor, void *destructor)', __cxa_vec_new2: 'void *(size_t count, size_t size, size_t padding, void *constructor, void *destructor, void *allocator, void *deallocator)', __cxa_vec_ctor: 'void (void *array, size_t count, size_t size, void *constructor, void *destructor)', __cxa_vec_dtor: 'void (void *array, size_t count, size_t size, void *destructor)', __cxa_vec_cleanup: 'void (void *array, size_t count, size_t size, void *destructor)', __cxa_vec_delete: 'void (void *array, size_t size, size_t padding, void *destructor)', __cxa_vec_delete2: 'void (void *array, size_t size, size_t padding, void *destructor, void *deallocator)', __cxa_vec_cctor: 'void (void *to, void *from, size_t count, size_t size, void *constructor, void *destructor)',
  _Unwind_RaiseException: 'int (void *exception)', _Unwind_ForcedUnwind: 'int (void *exception, void *stop, void *argument)', _Unwind_Resume_or_Rethrow: 'int (void *exception)', _Unwind_DeleteException: 'void (void *exception)', _Unwind_GetGR: 'uintptr_t (void *context, int index)', _Unwind_SetGR: 'void (void *context, int index, uintptr_t value)', _Unwind_GetIP: 'uintptr_t (void *context)', _Unwind_GetIPInfo: 'uintptr_t (void *context, int *before)', _Unwind_SetIP: 'void (void *context, uintptr_t value)', _Unwind_GetCFA: 'uintptr_t (void *context)', _Unwind_GetLanguageSpecificData: 'void *(void *context)', _Unwind_GetRegionStart: 'uintptr_t (void *context)', _Unwind_GetDataRelBase: 'uintptr_t (void *context)', _Unwind_GetTextRelBase: 'uintptr_t (void *context)', _Unwind_Backtrace: 'int (void *function, void *argument)', _Unwind_FindEnclosingFunction: 'void *(void *pc)', _Unwind_Find_FDE: 'void *(void *pc, void *bases)', _Unwind_Complete: 'void (void *exception)', _Unwind_VRS_Get: 'int (void *context, int kind, uint number, int form, void *value)', _Unwind_VRS_Set: 'int (void *context, int kind, uint number, int form, void *value)', _Unwind_VRS_Pop: 'int (void *context, int kind, uint discriminator, int form)', __gnu_unwind_frame: 'int (void *exception, void *context)',
  _Unwind_SjLj_Register: 'void (void *context)', _Unwind_SjLj_Unregister: 'void (void *context)', _Unwind_SjLj_RaiseException: 'int (void *exception)', _Unwind_SjLj_Resume: 'void (void *exception)', _Unwind_SjLj_Resume_or_Rethrow: 'int (void *exception)', _Unwind_SjLj_ForcedUnwind: 'int (void *exception, void *stop, void *argument)',
  __gcc_personality_v0: 'int (int version, int actions, ulonglong exceptionClass, void *exceptionObject, void *context)', __gxx_personality_sj0: 'int (int version, int actions, ulonglong exceptionClass, void *exceptionObject, void *context)', __aeabi_unwind_cpp_pr2: 'int (int state, void *ucbp, void *context)', __register_frame: 'void (void *begin)', __deregister_frame: 'void (void *begin)', __register_frame_info: 'void (const void *begin, void *object)', __deregister_frame_info: 'void *(const void *begin)', __register_frame_info_bases: 'void (const void *begin, void *object, void *text, void *data)', __deregister_frame_info_bases: 'void *(const void *begin)', __register_frame_table: 'void (void *begin)', __register_frame_info_table: 'void (void *begin, void *object)',
  __emutls_get_address: 'void *(void *control)', __tls_get_addr: 'void *(void *index)', ___tls_get_addr: 'void *(void *index)', __libc_start_main: 'int (void *main, int argc, char **argv, void *init, void *fini, void *rtld_fini, void *stack_end)', __libc_csu_init: 'void (int argc, char **argv, char **envp)', __libc_csu_fini: 'void (void)', __gmon_start__: 'void (void)', _ITM_deregisterTMCloneTable: 'void (void *table)', _ITM_registerTMCloneTable: 'void (void *table, size_t count)', __morestack_allocate_stack_space: 'void *(size_t size)', __enable_execute_stack: 'void (void *address)', __clear_cache: 'void (void *begin, void *end)',
};

// ---------- Routines of the compilers ----------
const SIGNED: Record<string, string> = { qi: 'schar', hi: 'short', si: 'int32_t', di: 'longlong', ti: 'int128' }, UNSIGNED: Record<string, string> = { qi: 'uchar', hi: 'ushort', si: 'uint32_t', di: 'ulonglong', ti: 'uint128' };
const FL = 'hf|bf|sf|df|xf|tf|kf', IN = 'qi|hi|si|di|ti', WORDS: Record<string, string> = { i: 'int', ui: 'uint', l: 'longlong', ul: 'ulonglong', x: 'longlong', ux: 'ulonglong', ll: 'longlong', ull: 'ulonglong', s: 'float', d: 'double', f: 'float', h: 'half' };
/** Names of the MSP430's run-time ABI, by those of libgcc. */
const MSP: Record<string, string> = { mpyi: 'mulhi3', mpyl: 'mulsi3', mpyll: 'muldi3', divi: 'divhi3', divu: 'udivhi3', divli: 'divsi3', divul: 'udivsi3', divlli: 'divdi3', divull: 'udivdi3', remi: 'modhi3', remu: 'umodhi3', remli: 'modsi3', remul: 'umodsi3', remlli: 'moddi3', remull: 'umoddi3', slli: 'ashlhi3', srai: 'ashrhi3', srli: 'lshrhi3', slll: 'ashlsi3', sral: 'ashrsi3', srll: 'lshrsi3', sllll: 'ashldi3', srall: 'ashrdi3', srlll: 'lshrdi3', addf: 'addsf3', subf: 'subsf3', mpyf: 'mulsf3', divf: 'divsf3', addd: 'adddf3', subd: 'subdf3', mpyd: 'muldf3', divd: 'divdf3', cvtfd: 'extendsfdf2', cvtdf: 'truncdfsf2', fixfli: 'fixsfsi', fixflli: 'fixsfdi', fixful: 'fixunssfsi', fixfull: 'fixunssfdi', fixdli: 'fixdfsi', fixdlli: 'fixdfdi', fixdul: 'fixunsdfsi', fixdull: 'fixunsdfdi', fltlif: 'floatsisf', fltllif: 'floatdisf', fltulf: 'floatunsisf', fltullf: 'floatundisf', fltlid: 'floatsidf', fltllid: 'floatdidf', fltuld: 'floatunsidf', fltulld: 'floatundidf', cmpf: 'cmpsf2', cmpd: 'cmpdf2', negf: 'negsf2', negd: 'negdf2' };
function routine(name: string, t: Target): Rule | undefined {
  const F: Record<string, string> = { hf: 'half', bf: 'bfloat16', sf: 'float', df: 'double', xf: 'float10', tf: /^PowerPC/.test(t.lang) ? 'ibm128' : 'float16', kf: 'float16' }, arm = /^ARM/.test(t.lang); let m: RegExpExecArray | null;
  if (/^sparc/i.test(t.lang)) {
    if ((m = /^\.(u?)(mul|div|rem)$/.exec(name))) { const w = m[1] ? 'uint' : 'int'; return { text: `${w} (${w} a, ${w} b)` }; }
    if ((m = /^_Qp_(\w+)$/.exec(name))) { const q = 'const float16 *', o = m[1]; let c: RegExpExecArray | null; if (/^(?:add|sub|mul|div)$/.test(o)) return { text: `void (float16 *result, ${q}a, ${q}b)` }; if (/^(?:neg|sqrt)$/.test(o)) return { text: `void (float16 *result, ${q}a)` }; if (/^(?:feq|fne|flt|fle|fgt|fge|cmpe?)$/.test(o)) return { text: `int (${q}a, ${q}b)` }; if ((c = /^(i|ui|x|ux|s|d)toq$/.exec(o))) return { text: `void (float16 *result, ${WORDS[c[1]]} a)` }; if ((c = /^qto(i|ui|x|ux|s|d)$/.exec(o))) return { text: `${WORDS[c[1]]} (${q}a)` }; }
    if ((m = /^_Q_(\w+)$/.exec(name))) { const o = m[1].replace(/^utoq/, 'uitoq').replace(/^qtou$/, 'qtoui'); let c: RegExpExecArray | null; if (/^(?:add|sub|mul|div)$/.test(o)) return { text: 'float16 (float16 a, float16 b)' }; if (/^(?:neg|sqrt)$/.test(o)) return { text: 'float16 (float16 a)' }; if (/^(?:feq|fne|flt|fle|fgt|fge|cmpe?)$/.test(o)) return { text: 'int (float16 a, float16 b)' }; if ((c = /^(i|ui|ll|ull|s|d)toq$/.exec(o))) return { text: `float16 (${WORDS[c[1]]} a)` }; if ((c = /^qto(i|ui|ll|ull|s|d)$/.exec(o))) return { text: `${WORDS[c[1]]} (float16 a)` }; }
  }
  if (/^pa-risc/i.test(t.lang) && (m = /^\$\$(mul|div|rem)([oU]?I?|U)(?:_(\d+))?$/.exec(name))) { const w = m[2] === 'U' ? 'uint' : 'int'; return { text: m[3] ? `${w} (${w} a)` : `${w} (${w} a, ${w} b)` }; }
  let n = name.replace(/^_+/, ''); if (n === name) return undefined;
  if (arm && n.startsWith('aeabi_')) {
    const q = n.slice(6), of = (c: string) => WORDS[c]; if ((m = /^([df])(add|sub|rsub|mul|div)$/.exec(q))) return { text: `${of(m[1])} (${of(m[1])} a, ${of(m[1])} b)`, plain: true }; if ((m = /^([df])neg$/.exec(q))) return { text: `${of(m[1])} (${of(m[1])} a)`, plain: true };
    if ((m = /^([df])cmp(?:eq|lt|le|ge|gt|un)$/.exec(q))) return { text: `int (${of(m[1])} a, ${of(m[1])} b)`, plain: true }; if ((m = /^([df])2(u?)(iz|lz)$/.exec(q))) return { text: `${m[2] ? 'u' : ''}${m[3] === 'iz' ? 'int' : 'longlong'} (${of(m[1])} a)`, plain: true };
    if ((m = /^(i|ui|l|ul)2([dfh])$/.exec(q))) return { text: `${of(m[2])} (${WORDS[m[1]]} a)`, plain: true }; if ((m = /^([dfh])2([dfh])(?:_alt)?$/.exec(q))) return { text: `${of(m[2])} (${of(m[1])} a)`, plain: true };
    const L: Record<string, string> = { lmul: 'longlong (longlong a, longlong b)', lasr: 'longlong (longlong a, int count)', llsl: 'longlong (longlong a, int count)', llsr: 'ulonglong (ulonglong a, int count)', lcmp: 'int (longlong a, longlong b)', ulcmp: 'int (ulonglong a, ulonglong b)', idiv0: 'int (int value)', ldiv0: 'longlong (longlong value)', idivmod: 'ulonglong (int numerator, int denominator)', uidivmod: 'ulonglong (uint numerator, uint denominator)', uread4: 'int (void *address)', uread8: 'longlong (void *address)', uwrite4: 'int (int value, void *address)', uwrite8: 'longlong (longlong value, void *address)', memmove4: 'void (void *dest, const void *src, size_t n)', memmove8: 'void (void *dest, const void *src, size_t n)', read_tp: 'void *(void)' }; return L[q] ? { text: L[q] } : undefined;
  }
  if (/^TI_MSP430/.test(t.lang) && n.startsWith('mspabi_')) { const to = MSP[n.slice(7).replace(/_(?:hw|hw32|f5hw|sw)$/, '')]; if (!to || /^(?:add|sub|mul|div|udiv|mod|umod|cmp)(?:df|di)/.test(to)) return undefined; n = to; }
  if (/^Hexagon/.test(t.lang)) n = n.replace(/^(?:hexagon|qdsp)_/, '');
  // The registers of these routines are their own on the AVR
  if (/^avr8/.test(t.lang)) return undefined;
  const plain = (...k: string[]) => (arm || /^68|^Coldfire/i.test(t.lang)) && k.every((x) => /^(?:sf|df|hf)$/.test(x)), ruled = (text: string, ...k: string[]): Rule => (plain(...k) ? { text, plain: true } : { text });
  if ((m = new RegExp(`^(?:add|sub|mul|div)(${FL})3$`).exec(n))) return ruled(`${F[m[1]]} (${F[m[1]]} a, ${F[m[1]]} b)`, m[1]);
  if ((m = new RegExp(`^(?:neg|abs)(${FL})2$`).exec(n))) return ruled(`${F[m[1]]} (${F[m[1]]} a)`, m[1]);
  if ((m = new RegExp(`^(?:eq|ne|lt|le|gt|ge|unord|cmp)(${FL})2$`).exec(n))) return ruled(`int (${F[m[1]]} a, ${F[m[1]]} b)`, m[1]);
  if ((m = new RegExp(`^(?:extend|trunc)(${FL})(${FL})2$`).exec(n))) return ruled(`${F[m[2]]} (${F[m[1]]} a)`, m[1], m[2]);
  if ((m = /^gnu_([hfd])2([hf])_(?:ieee|alternative)$/.exec(n))) return { text: `${WORDS[m[2]]} (${WORDS[m[1]]} a)`, ...(arm ? { plain: true } : {}) };
  if ((m = new RegExp(`^fix(uns)?(${FL})(${IN})$`).exec(n))) return ruled(`${(m[1] ? UNSIGNED : SIGNED)[m[3]]} (${F[m[2]]} a)`, m[2]);
  if ((m = new RegExp(`^float(un)?(${IN})(${FL})$`).exec(n))) return ruled(`${F[m[3]]} (${(m[1] ? UNSIGNED : SIGNED)[m[2]]} a)`, m[3]);
  if ((m = new RegExp(`^powi(${FL})2$`).exec(n))) return { text: `${F[m[1]]} (${F[m[1]]} x, int n)` };
  if ((m = new RegExp(`^(ashl|ashr|lshr|mul|div|udiv|mod|umod)(${IN})3$`).exec(n))) { const w = (m[1][0] === 'u' || m[1] === 'lshr' ? UNSIGNED : SIGNED)[m[2]]; return { text: /^(?:ash|lsh)/.test(m[1]) ? `${w} (${w} a, int count)` : `${w} (${w} a, ${w} b)` }; }
  if ((m = /^(u?)cmp(si|di|ti)2$/.exec(n))) { const w = (m[1] ? UNSIGNED : SIGNED)[m[2]]; return { text: `int (${w} a, ${w} b)` }; }
  if ((m = /^(u?)divmod(hi|si|di|ti)4$/.exec(n))) { const w = (m[1] ? UNSIGNED : SIGNED)[m[2]]; return { text: `${w} (${w} a, ${w} b, ${w} *rest)` }; }
  if ((m = /^(clz|ctz|clrsb|ffs|popcount|parity|bswap|neg)(hi|si|di|ti)2$/.exec(n))) { const w = (/^(?:clrsb|ffs|neg)$/.test(m[1]) ? SIGNED : UNSIGNED)[m[2]]; return { text: `${/^(?:bswap|neg)$/.test(m[1]) ? w : 'int'} (${w} a)` }; }
  if ((m = /^(add|sub|mul|neg|abs)v(si|di|ti)[23]$/.exec(n))) { const w = SIGNED[m[2]]; return { text: /^(?:neg|abs)$/.test(m[1]) ? `${w} (${w} a)` : `${w} (${w} a, ${w} b)` }; }
  if ((m = /^(?:add|sub|mul)o(si|di|ti)4$/.exec(n))) { const w = SIGNED[m[1]]; return { text: `${w} (${w} a, ${w} b, int *overflow)` }; }
  if (/^PowerPC/.test(t.lang) && /^gcc_q(?:add|sub|mul|div)$/.test(n)) return { text: 'ibm128 (double a, double al, double b, double bl)' };
  return undefined;
}

/** What is known of a function by its name alone, as the text of its type: “double (double x)”. */
export function ruleOf(name: string, t: Target): Rule | undefined {
  if (name.length < 2 || name.length > 80) return undefined;
  const said = (o: Record<string, string>): Rule | undefined => (Object.hasOwn(o, name) ? { text: o[name] } : undefined), m = said(RUNTIME) ?? said(FENV) ?? routine(name, t); if (m) return m;
  const s = maths(name, t); return s ? { text: s } : undefined;
}
