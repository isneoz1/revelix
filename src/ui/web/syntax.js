// Coloration légère, ligne par ligne, sans dépendance.
const W = (s) => new Set(s.split(' '));
const KW = {
  c: W('if else while for do switch case default break continue return goto sizeof struct union enum typedef static extern const volatile unsigned signed void char short int long float double bool true false NULL auto register inline'),
  rust: W('as break const continue crate else enum extern false fn for if impl in let loop match mod move mut pub ref return self Self static struct super trait true type unsafe use where while async await dyn'),
  java: W('abstract assert boolean break byte case catch char class const continue default do double else enum extends final finally float for goto if implements import instanceof int interface long native new package private protected public return short static strictfp super switch synchronized this throw throws transient try void volatile while true false null var record sealed permits yield'),
  cs: W('abstract as base bool break byte case catch char checked class const continue decimal default delegate do double else enum event explicit extern false finally fixed float for foreach goto if implicit in int interface internal is lock long namespace new null object operator out override params private protected public readonly ref return sbyte sealed short sizeof stackalloc static string struct switch this throw true try typeof uint ulong unchecked unsafe ushort using virtual void volatile while var async await yield get set init where'),
  js: W('await async break case catch class const continue debugger default delete do else export extends false finally for function get if import in instanceof let new null of return set static super switch this throw true try typeof undefined var void while with yield'),
  py: W('False None True and as assert async await break class continue def del elif else except finally for from global if import in is lambda nonlocal not or pass raise return try while with yield match case'),
  lua: W('and break do else elseif end false for function goto if in local nil not or repeat return then true until while'),
  erl: W('after begin case catch cond end fun if let of receive try when and or not andalso orelse module export'),
  vb: W('Sub Function End If Then Else ElseIf For Next Each In While Wend Do Loop Until Dim As Set Let Const Private Public Exit Call On Error Resume GoTo With Select Case True False Nothing New ByVal ByRef Integer Long String Variant Boolean Object'),
};
const TY = /^(u?int(8|16|32|64|128)?_t|undefined\d*|u?(char|short|int|long)|byte|word|dword|qword|size_t|ssize_t|code|bool|[iu](8|16|32|64|128|size)|f(32|64)|str|String|Vec|Option|Result|Box|Arc|Rc|usize|isize|[A-Z][A-Z0-9_]*_t|HANDLE|HWND|DWORD|LPVOID|LP\w+|P?UNICODE_STRING)$/;
const RE = {
  c: /\/\/.*|\/\*.*?(?:\*\/|$)|"(?:\\.|[^"\\])*"?|'(?:\\.|[^'\\])+'|\b0x[\da-fA-F_]+\w*|\b\d[\w.]*|[A-Za-z_$][\w$]*(?:::[A-Za-z_$][\w$]*)*!?|\s+|[^\w\s"'/]+|./gu,
  py: /#.*|[rbfuRBFU]{0,2}"(?:\\.|[^"\\])*"?|[rbfuRBFU]{0,2}'(?:\\.|[^'\\])*'?|\b0x[\da-fA-F]+|\b\d[\w.]*|[A-Za-z_]\w*|\s+|[^\w\s"'#]+|./gu,
  xml: /<!--.*?(?:-->|$)|<\/?[\w:.-]+|\/?>|[\w:.-]+(?==)|"[^"]*"|\s+|[^<>"\s]+|./gu,
  lua: /--.*|"(?:\\.|[^"\\])*"?|'(?:\\.|[^'\\])*'?|\b0x[\da-fA-F]+|\b\d[\w.]*|[A-Za-z_]\w*|\s+|[^\w\s"'-]+|./gu,
  erl: /%.*|"(?:\\.|[^"\\])*"?|'(?:\\.|[^'\\])*'?|\b\d[\w.#]*|[A-Za-z_]\w*|\s+|[^\w\s"'%]+|./gu,
};
const EXT = { c: 'c', h: 'c', cpp: 'c', rs: 'rust', java: 'java', kt: 'java', cs: 'cs', js: 'js', mjs: 'js', ts: 'js', json: 'js', py: 'py', lua: 'lua', xml: 'xml', html: 'xml', plist: 'xml', svg: 'xml', smali: 'c', go: 'c', sh: 'py', yml: 'py', yaml: 'py', toml: 'py', ini: 'py' };
export const langOf = (p = '') => EXT[String(p).split('.').pop()?.toLowerCase()] ?? '';
/** Lignes qui commencent à l'intérieur d'un commentaire sur plusieurs lignes. */
function commentState(lines) {
  const inC = new Uint8Array(lines.length);
  let on = 0;
  for (let i = 0; i < lines.length; i++) {
    inC[i] = on;
    const s = String(lines[i]);
    let p = 0;
    if (on) { const e = s.indexOf('*/'); if (e < 0) continue; p = e + 2; on = 0; }
    for (;;) {
      const a = s.indexOf('/*', p);
      if (a < 0) break;
      const l = s.indexOf('//', p);
      if (l >= 0 && l < a) break;
      if (s.slice(p, a).split('"').length % 2 === 0) { p = a + 2; continue; }
      const b = s.indexOf('*/', a + 2);
      if (b < 0) { on = 1; break; }
      p = b + 2;
    }
  }
  return inC;
}
/** Renvoie une fonction (indice, ligne) → [[texte, classe]]. */
export function tokens(lang, lines) {
  if (!lang) return (_i, s) => [[s, '']];
  const fam = { rust: 'c', java: 'c', cs: 'c', js: 'c', py: 'py', xml: 'xml', lua: 'lua', erl: 'erl', vb: 'c' }[lang] ?? 'c', re = RE[fam], kw = KW[lang] ?? KW.c;
  const inC = lines && fam === 'c' ? commentState(lines) : null;
  return (i, line) => {
    let s = line;
    const out = [];
    if (s.length > 4000) return [[s, '']];
    if (inC?.[i]) { const e = s.indexOf('*/'); if (e < 0) return [[s, 'co']]; out.push([s.slice(0, e + 2), 'co']); s = s.slice(e + 2); }
    re.lastIndex = 0;
    for (let m; (m = re.exec(s));) {
      const t = m[0], c = t[0];
      if (!t) { re.lastIndex++; continue; }
      if (fam === 'xml') out.push([t, t.startsWith('<!--') ? 'co' : c === '<' || t === '>' || t === '/>' ? 'k' : c === '"' ? 'st' : s[re.lastIndex] === '=' ? 'ty' : '']);
      else if (/^\s/.test(t)) out.push([t, '']);
      else if (t.startsWith('//') || t.startsWith('/*') || (fam === 'py' && c === '#') || (fam === 'lua' && t.startsWith('--')) || (fam === 'erl' && c === '%')) out.push([t, 'co']);
      else if (c === '"' || (c === "'" && t.length > 1) || (fam === 'py' && /^[rbfuRBFU]{1,2}["']/.test(t))) out.push([t, 'st']);
      else if (/^\d/.test(t)) out.push([t, 'nu']);
      else if (/^[A-Za-z_$]/.test(t)) out.push([t, kw.has(t) ? 'k' : TY.test(t) ? 'ty' : 'id']);
      else out.push([t, '']);
    }
    return out;
  };
}
