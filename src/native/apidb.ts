// Base de prototypes et de types : Win32/NT (générée), libc/POSIX, JNI, chargée à la demande.
import { readFileSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import { join } from 'node:path';
import { enginesDir } from '../util/paths.ts';
import type { TypeDb } from './ctypes.ts';
import type { Program } from './program.ts';

interface Win32Db { f: Record<string, string>; t: Record<string, string>; dll: Record<string, string>; c: Record<string, Record<string, number>> }
let win: Win32Db | undefined;
export function win32(): Win32Db { return (win ??= JSON.parse(gunzipSync(readFileSync(join(enginesDir(), 'types', 'win32.json.gz'))).toString('utf8')) as Win32Db); }

/** Nom symbolique d'un code (WM_*, ERROR_*, STATUS_*, IOCTL…). */
let rev: Map<string, Map<number, string>> | undefined;
export function constantName(group: 'WM' | 'ERROR' | 'STATUS' | 'IOCTL' | 'FSCTL' | 'HRESULT', value: number): string | undefined {
  rev ??= new Map();
  let m = rev.get(group);
  if (!m) { m = new Map(); for (const [k, v] of Object.entries(win32().c[group] ?? {})) if (!m.has(v >>> 0)) m.set(v >>> 0, k); rev.set(group, m); }
  return m.get(value >>> 0);
}

const JNI = 'reserved0 reserved1 reserved2 reserved3 GetVersion DefineClass FindClass FromReflectedMethod FromReflectedField ToReflectedMethod GetSuperclass IsAssignableFrom ToReflectedField Throw ThrowNew ExceptionOccurred ExceptionDescribe ExceptionClear FatalError PushLocalFrame PopLocalFrame NewGlobalRef DeleteGlobalRef DeleteLocalRef IsSameObject NewLocalRef EnsureLocalCapacity AllocObject NewObject NewObjectV NewObjectA GetObjectClass IsInstanceOf GetMethodID CallObjectMethod CallObjectMethodV CallObjectMethodA CallBooleanMethod CallBooleanMethodV CallBooleanMethodA CallByteMethod CallByteMethodV CallByteMethodA CallCharMethod CallCharMethodV CallCharMethodA CallShortMethod CallShortMethodV CallShortMethodA CallIntMethod CallIntMethodV CallIntMethodA CallLongMethod CallLongMethodV CallLongMethodA CallFloatMethod CallFloatMethodV CallFloatMethodA CallDoubleMethod CallDoubleMethodV CallDoubleMethodA CallVoidMethod CallVoidMethodV CallVoidMethodA CallNonvirtualObjectMethod CallNonvirtualObjectMethodV CallNonvirtualObjectMethodA CallNonvirtualBooleanMethod CallNonvirtualBooleanMethodV CallNonvirtualBooleanMethodA CallNonvirtualByteMethod CallNonvirtualByteMethodV CallNonvirtualByteMethodA CallNonvirtualCharMethod CallNonvirtualCharMethodV CallNonvirtualCharMethodA CallNonvirtualShortMethod CallNonvirtualShortMethodV CallNonvirtualShortMethodA CallNonvirtualIntMethod CallNonvirtualIntMethodV CallNonvirtualIntMethodA CallNonvirtualLongMethod CallNonvirtualLongMethodV CallNonvirtualLongMethodA CallNonvirtualFloatMethod CallNonvirtualFloatMethodV CallNonvirtualFloatMethodA CallNonvirtualDoubleMethod CallNonvirtualDoubleMethodV CallNonvirtualDoubleMethodA CallNonvirtualVoidMethod CallNonvirtualVoidMethodV CallNonvirtualVoidMethodA GetFieldID GetObjectField GetBooleanField GetByteField GetCharField GetShortField GetIntField GetLongField GetFloatField GetDoubleField SetObjectField SetBooleanField SetByteField SetCharField SetShortField SetIntField SetLongField SetFloatField SetDoubleField GetStaticMethodID CallStaticObjectMethod CallStaticObjectMethodV CallStaticObjectMethodA CallStaticBooleanMethod CallStaticBooleanMethodV CallStaticBooleanMethodA CallStaticByteMethod CallStaticByteMethodV CallStaticByteMethodA CallStaticCharMethod CallStaticCharMethodV CallStaticCharMethodA CallStaticShortMethod CallStaticShortMethodV CallStaticShortMethodA CallStaticIntMethod CallStaticIntMethodV CallStaticIntMethodA CallStaticLongMethod CallStaticLongMethodV CallStaticLongMethodA CallStaticFloatMethod CallStaticFloatMethodV CallStaticFloatMethodA CallStaticDoubleMethod CallStaticDoubleMethodV CallStaticDoubleMethodA CallStaticVoidMethod CallStaticVoidMethodV CallStaticVoidMethodA GetStaticFieldID GetStaticObjectField GetStaticBooleanField GetStaticByteField GetStaticCharField GetStaticShortField GetStaticIntField GetStaticLongField GetStaticFloatField GetStaticDoubleField SetStaticObjectField SetStaticBooleanField SetStaticByteField SetStaticCharField SetStaticShortField SetStaticIntField SetStaticLongField SetStaticFloatField SetStaticDoubleField NewString GetStringLength GetStringChars ReleaseStringChars NewStringUTF GetStringUTFLength GetStringUTFChars ReleaseStringUTFChars GetArrayLength NewObjectArray GetObjectArrayElement SetObjectArrayElement NewBooleanArray NewByteArray NewCharArray NewShortArray NewIntArray NewLongArray NewFloatArray NewDoubleArray GetBooleanArrayElements GetByteArrayElements GetCharArrayElements GetShortArrayElements GetIntArrayElements GetLongArrayElements GetFloatArrayElements GetDoubleArrayElements ReleaseBooleanArrayElements ReleaseByteArrayElements ReleaseCharArrayElements ReleaseShortArrayElements ReleaseIntArrayElements ReleaseLongArrayElements ReleaseFloatArrayElements ReleaseDoubleArrayElements GetBooleanArrayRegion GetByteArrayRegion GetCharArrayRegion GetShortArrayRegion GetIntArrayRegion GetLongArrayRegion GetFloatArrayRegion GetDoubleArrayRegion SetBooleanArrayRegion SetByteArrayRegion SetCharArrayRegion SetShortArrayRegion SetIntArrayRegion SetLongArrayRegion SetFloatArrayRegion SetDoubleArrayRegion RegisterNatives UnregisterNatives MonitorEnter MonitorExit GetJavaVM GetStringRegion GetStringUTFRegion GetPrimitiveArrayCritical ReleasePrimitiveArrayCritical GetStringCritical ReleaseStringCritical NewWeakGlobalRef DeleteWeakGlobalRef ExceptionCheck NewDirectByteBuffer GetDirectBufferAddress GetDirectBufferCapacity GetObjectRefType'.split(' ');
/** Types Java des fonctions JNI typées (Call<T>Method, Get<T>Field…). */
const JT: Record<string, string> = { Object: 'jobject', Void: 'void', Boolean: 'jboolean', Byte: 'jbyte', Char: 'jchar', Short: 'jshort', Int: 'jint', Long: 'jlong', Float: 'jfloat', Double: 'jdouble' };
/** Prototypes de la table JNINativeInterface (jni.h, JNI 1.6) hors familles régulières. */
const JNI_FIXED: Record<string, string> = {
  GetVersion: 'jint (JNIEnv *env)', DefineClass: 'jclass (JNIEnv *env, const char *name, jobject loader, const jbyte *buf, jsize len)', FindClass: 'jclass (JNIEnv *env, const char *name)',
  FromReflectedMethod: 'jmethodID (JNIEnv *env, jobject method)', FromReflectedField: 'jfieldID (JNIEnv *env, jobject field)', ToReflectedMethod: 'jobject (JNIEnv *env, jclass cls, jmethodID methodID, jboolean isStatic)',
  GetSuperclass: 'jclass (JNIEnv *env, jclass clazz)', IsAssignableFrom: 'jboolean (JNIEnv *env, jclass clazz1, jclass clazz2)', ToReflectedField: 'jobject (JNIEnv *env, jclass cls, jfieldID fieldID, jboolean isStatic)',
  Throw: 'jint (JNIEnv *env, jthrowable obj)', ThrowNew: 'jint (JNIEnv *env, jclass clazz, const char *message)', ExceptionOccurred: 'jthrowable (JNIEnv *env)', ExceptionDescribe: 'void (JNIEnv *env)', ExceptionClear: 'void (JNIEnv *env)',
  FatalError: 'void (JNIEnv *env, const char *msg)', PushLocalFrame: 'jint (JNIEnv *env, jint capacity)', PopLocalFrame: 'jobject (JNIEnv *env, jobject result)', NewGlobalRef: 'jobject (JNIEnv *env, jobject obj)',
  DeleteGlobalRef: 'void (JNIEnv *env, jobject globalRef)', DeleteLocalRef: 'void (JNIEnv *env, jobject localRef)', IsSameObject: 'jboolean (JNIEnv *env, jobject ref1, jobject ref2)', NewLocalRef: 'jobject (JNIEnv *env, jobject ref)',
  EnsureLocalCapacity: 'jint (JNIEnv *env, jint capacity)', AllocObject: 'jobject (JNIEnv *env, jclass clazz)', NewObject: 'jobject (JNIEnv *env, jclass clazz, jmethodID methodID, ...)',
  NewObjectV: 'jobject (JNIEnv *env, jclass clazz, jmethodID methodID, void *args)', NewObjectA: 'jobject (JNIEnv *env, jclass clazz, jmethodID methodID, const jvalue *args)', GetObjectClass: 'jclass (JNIEnv *env, jobject obj)',
  IsInstanceOf: 'jboolean (JNIEnv *env, jobject obj, jclass clazz)', GetMethodID: 'jmethodID (JNIEnv *env, jclass clazz, const char *name, const char *sig)', GetFieldID: 'jfieldID (JNIEnv *env, jclass clazz, const char *name, const char *sig)',
  GetStaticMethodID: 'jmethodID (JNIEnv *env, jclass clazz, const char *name, const char *sig)', GetStaticFieldID: 'jfieldID (JNIEnv *env, jclass clazz, const char *name, const char *sig)',
  NewString: 'jstring (JNIEnv *env, const jchar *unicodeChars, jsize len)', GetStringLength: 'jsize (JNIEnv *env, jstring string)', GetStringChars: 'const jchar *(JNIEnv *env, jstring string, jboolean *isCopy)',
  ReleaseStringChars: 'void (JNIEnv *env, jstring string, const jchar *chars)', NewStringUTF: 'jstring (JNIEnv *env, const char *bytes)', GetStringUTFLength: 'jsize (JNIEnv *env, jstring string)',
  GetStringUTFChars: 'const char *(JNIEnv *env, jstring string, jboolean *isCopy)', ReleaseStringUTFChars: 'void (JNIEnv *env, jstring string, const char *utf)', GetArrayLength: 'jsize (JNIEnv *env, jarray array)',
  NewObjectArray: 'jobjectArray (JNIEnv *env, jsize length, jclass elementClass, jobject initialElement)', GetObjectArrayElement: 'jobject (JNIEnv *env, jobjectArray array, jsize index)',
  SetObjectArrayElement: 'void (JNIEnv *env, jobjectArray array, jsize index, jobject value)', RegisterNatives: 'jint (JNIEnv *env, jclass clazz, const JNINativeMethod *methods, jint nMethods)',
  UnregisterNatives: 'jint (JNIEnv *env, jclass clazz)', MonitorEnter: 'jint (JNIEnv *env, jobject obj)', MonitorExit: 'jint (JNIEnv *env, jobject obj)', GetJavaVM: 'jint (JNIEnv *env, JavaVM **vm)',
  GetStringRegion: 'void (JNIEnv *env, jstring str, jsize start, jsize len, jchar *buf)', GetStringUTFRegion: 'void (JNIEnv *env, jstring str, jsize start, jsize len, char *buf)',
  GetPrimitiveArrayCritical: 'void *(JNIEnv *env, jarray array, jboolean *isCopy)', ReleasePrimitiveArrayCritical: 'void (JNIEnv *env, jarray array, void *carray, jint mode)',
  GetStringCritical: 'const jchar *(JNIEnv *env, jstring string, jboolean *isCopy)', ReleaseStringCritical: 'void (JNIEnv *env, jstring string, const jchar *carray)', NewWeakGlobalRef: 'jweak (JNIEnv *env, jobject obj)',
  DeleteWeakGlobalRef: 'void (JNIEnv *env, jweak obj)', ExceptionCheck: 'jboolean (JNIEnv *env)', NewDirectByteBuffer: 'jobject (JNIEnv *env, void *address, jlong capacity)', GetDirectBufferAddress: 'void *(JNIEnv *env, jobject buf)',
  GetDirectBufferCapacity: 'jlong (JNIEnv *env, jobject buf)', GetObjectRefType: 'jint (JNIEnv *env, jobject obj)',
};
/** Prototype d'une entrée de la table JNI, sous forme de champ « type (*nom)(paramètres); ». */
function jniField(n: string): string {
  const fp = (proto: string) => { const k = proto.indexOf('('); return `${proto.slice(0, k).trim()} (*${n})${proto.slice(k)};`; };
  if (JNI_FIXED[n]) return fp(JNI_FIXED[n]);
  let m = n.match(/^Call(Nonvirtual|Static)?(\w+?)Method(V|A)?$/);
  if (m && JT[m[2]]) {
    const self = m[1] === 'Nonvirtual' ? 'jobject obj, jclass clazz' : m[1] === 'Static' ? 'jclass clazz' : 'jobject obj';
    return fp(`${JT[m[2]]} (JNIEnv *env, ${self}, jmethodID methodID, ${m[3] === 'V' ? 'void *args' : m[3] === 'A' ? 'const jvalue *args' : '...'})`);
  }
  m = n.match(/^(Get|Set)(Static)?(\w+)Field$/);
  if (m && JT[m[3]] && m[3] !== 'Void') { const o = m[2] ? 'jclass clazz' : 'jobject obj'; return fp(m[1] === 'Get' ? `${JT[m[3]]} (JNIEnv *env, ${o}, jfieldID fieldID)` : `void (JNIEnv *env, ${o}, jfieldID fieldID, ${JT[m[3]]} value)`); }
  m = n.match(/^(New|Get|Release|Set)(\w+?)Array(Elements|Region)?$/);
  if (m && JT[m[2]] && m[2] !== 'Object' && m[2] !== 'Void') {
    const t = JT[m[2]], a = `${t}Array array`;
    if (m[1] === 'New' && !m[3]) return fp(`${t}Array (JNIEnv *env, jsize length)`);
    if (m[1] === 'Get' && m[3] === 'Elements') return fp(`${t} *(JNIEnv *env, ${a}, jboolean *isCopy)`);
    if (m[1] === 'Release' && m[3] === 'Elements') return fp(`void (JNIEnv *env, ${a}, ${t} *elems, jint mode)`);
    if (m[1] === 'Get' && m[3] === 'Region') return fp(`void (JNIEnv *env, ${a}, jsize start, jsize len, ${t} *buf)`);
    if (m[1] === 'Set' && m[3] === 'Region') return fp(`void (JNIEnv *env, ${a}, jsize start, jsize len, const ${t} *buf)`);
  }
  return `void *${n};`;
}
const JNI_TYPES = 'typedef void *jobject; typedef void *jclass; typedef void *jstring; typedef void *jarray; typedef void *jthrowable; typedef void *jweak; typedef void *jobjectArray; typedef void *jbooleanArray; typedef void *jbyteArray; typedef void *jcharArray; typedef void *jshortArray; typedef void *jintArray; typedef void *jlongArray; typedef void *jfloatArray; typedef void *jdoubleArray; typedef void *jmethodID; typedef void *jfieldID; typedef int jint; typedef longlong jlong; typedef uchar jboolean; typedef schar jbyte; typedef ushort jchar; typedef short jshort; typedef float jfloat; typedef double jdouble; typedef int jsize; typedef union jvalue { jboolean z; jbyte b; jchar c; jshort s; jint i; jlong j; jfloat f; jdouble d; jobject l; } jvalue; typedef struct JNINativeMethod { char *name; char *signature; void *fnPtr; } JNINativeMethod;';
export const JNI_HEADER = `${JNI_TYPES} struct JNIEnv_; typedef struct JNIEnv_ JNIEnv; struct JavaVM_; typedef struct JavaVM_ JavaVM; struct JNINativeInterface { ${JNI.map(jniField).join(' ')} }; struct JNIEnv_ { struct JNINativeInterface *functions; }; struct JNIInvokeInterface { void *r0; void *r1; void *r2; jint (*DestroyJavaVM)(JavaVM *vm); jint (*AttachCurrentThread)(JavaVM *vm, JNIEnv **p_env, void *thr_args); jint (*DetachCurrentThread)(JavaVM *vm); jint (*GetEnv)(JavaVM *vm, void **env, jint version); jint (*AttachCurrentThreadAsDaemon)(JavaVM *vm, JNIEnv **p_env, void *thr_args); }; struct JavaVM_ { struct JNIInvokeInterface *functions; };`;

let libc: string | undefined;
/** Découpe un en-tête en déclarations indexées par nom, analysées seulement à la demande. */
function indexDecls(src: string): { pre: string[]; f: Map<string, string> } {
  const pre: string[] = [], f = new Map<string, string>();
  const text = src.replace(/\/\*[\s\S]*?\*\//g, ' ');
  let depth = 0, start = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '{') depth++; else if (c === '}') depth--; else if (c === ';' && depth === 0) {
      const d = text.slice(start, i + 1).trim();
      start = i + 1;
      const m = d.match(/([A-Za-z_]\w*)\s*\(/);
      if (/^(typedef|struct|union|enum)\b[^()]*\{|^typedef/.test(d)) pre.push(d); else if (m) f.set(m[1], d); else if (d.length > 1) pre.push(d);
    }
  }
  return { pre, f };
}
let libcIdx: ReturnType<typeof indexDecls> | undefined;

/** Branche les bases sur le système de types d'un programme. */
export function attachApis(p: Program) {
  const db = p.types;
  libc ??= readFileSync(join(enginesDir(), 'types', 'libc.h'), 'utf8');
  libcIdx ??= indexDecls(libc);
  const bits = p.arch.bits === 64 ? '@64' : '@32';
  const busy = new Set<string>();
  let preLoaded = false;
  // bionic : d_ino et d_off ont 64 bits, même en 32 bits (d_name à 0x13)
  const bionic = (d: string) => (p.os === 'android' ? d.replace('struct dirent { ulong d_ino; long d_off;', 'struct dirent { ulonglong d_ino; longlong d_off;') : d);
  const loadPre = () => { if (preLoaded) return; preLoaded = true; for (const d of libcIdx!.pre) { try { db.parse(bionic(d)); } catch { /* déclaration ignorée */ } } };
  if (p.os !== 'windows' && p.os !== 'efi') loadPre();
  db.lazy = (kind, name) => {
    const key = kind + name;
    if (busy.has(key)) return false;
    busy.add(key);
    try {
      if (kind === 'func') {
        if (p.os === 'windows') {
          const w = win32(), d = (p.arch.bits === 32 ? w.f[name + '@32'] : undefined) ?? w.f[name] ?? (name.startsWith('Zw') ? w.f['Nt' + name.slice(2)]?.replace(' Nt', ' Zw') : undefined);
          if (d) { db.parse(d); return db.funcs.has(name); }
        }
        const l = libcIdx!.f.get(name);
        if (l) { loadPre(); db.parse(l); return db.funcs.has(name); }
        return false;
      }
      if (p.os === 'windows') { const w = win32(), d = w.t[name + bits] ?? w.t[name]; if (d) { db.parse(d); return true; } }
      return false;
    } catch { return false; } finally { busy.delete(key); }
  };
  if (p.os === 'android' || [...p.byName.keys()].some((n) => n.startsWith('Java_') || n === 'JNI_OnLoad')) {
    try {
      db.parse(JNI_HEADER);
      for (const e of p.exports) {
        if (e.name.startsWith('Java_')) db.parse(`void *${e.name}(JNIEnv *env, jobject thiz, void *a3, void *a4);`);
        else if (e.name === 'JNI_OnLoad') db.parse('jint JNI_OnLoad(JavaVM *vm, void *reserved);');
      }
    } catch { /* facultatif */ }
  }
}
/** DLL d'origine habituelle d'une API. */
export const apiDll = (name: string) => win32().dll[name];
export const apiDecl = (name: string): string | undefined => win32().f[name] ?? (libcIdx ??= indexDecls(readFileSync(join(enginesDir(), 'types', 'libc.h'), 'utf8'))).f.get(name);
export const typeDecl = (name: string): string | undefined => win32().t[name] ?? win32().t[name + '@64'];
export function searchApis(q: string, limit = 50): { name: string; decl: string; dll?: string }[] {
  const re = new RegExp(q, 'i'), out: { name: string; decl: string; dll?: string }[] = [];
  for (const [n, d] of Object.entries(win32().f)) if (re.test(n)) { out.push({ name: n, decl: d, dll: win32().dll[n] }); if (out.length >= limit) return out; }
  apiDecl('');
  for (const [n, d] of libcIdx!.f) if (re.test(n)) { out.push({ name: n, decl: d }); if (out.length >= limit) break; }
  return out;
}
