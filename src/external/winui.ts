// Interface graphique d'un programme Windows par UI Automation : arbre des éléments, changements, action sur un élément.
import { run } from './process.ts';

export interface UiNode { depth: number; type: string; name: string; id: string; cls: string; value: string; enabled: boolean; box: string; patterns: string }
// Le script reçoit ses paramètres par l'entrée standard (JSON) : aucun texte n'est inséré dans le code.
const SCRIPT = String.raw`
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, UIAutomationProvider, WindowsBase
# Sous PowerShell, le chargement automatique des fournisseurs echoue (pas d'assemblage d'entree) : ils sont enregistres a la main.
try {
  $flag = [System.Windows.Automation.AutomationElement].Assembly.GetType('MS.Internal.Automation.ProxyManager').GetField('_defaultProxiesNeeded', 'NonPublic,Static')
  if ($flag) { $flag.SetValue($null, $false) }
  $cs = [System.Reflection.Assembly]::LoadWithPartialName('UIAutomationClientsideProviders')
  [System.Windows.Automation.ClientSettings]::RegisterClientSideProviders($cs.GetType('UIAutomationClientsideProviders.UIAutomationClientSideProviders').GetField('ClientSideProviderDescriptionTable').GetValue($null))
} catch { }
$q = [Console]::In.ReadToEnd() | ConvertFrom-Json
$A = [System.Windows.Automation.AutomationElement]
$root = $A::RootElement
$T = [System.Windows.Automation.TreeScope]
$win = @()
foreach ($w in $root.FindAll($T::Children, [System.Windows.Automation.Condition]::TrueCondition)) {
  try { $i = $w.Current } catch { continue }
  if ($q.pid -and $i.ProcessId -ne [int]$q.pid) { continue }
  if ($q.title -and ($i.Name -notlike ('*' + $q.title + '*'))) { continue }
  $win += $w
}
if ($q.mode -eq 'windows') {
  $out = foreach ($w in $win) { $i = $w.Current; @{ name = $i.Name; pid = $i.ProcessId; cls = $i.ClassName; handle = $i.NativeWindowHandle; box = $i.BoundingRectangle.ToString() } }
  ConvertTo-Json -Compress -Depth 4 -InputObject @($out); return
}
if ($win.Count -eq 0) { throw 'Aucune fenetre correspondante.' }
$walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
$script:n = 0
function Read-Node($e, $d) {
  if ($script:n -ge [int]$q.max -or $d -gt 40) { return }
  try { $i = $e.Current } catch { return }
  $script:n++
  $v = ''
  $p = $null
  try { if ($e.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$p) -and -not $i.IsPassword) { $v = $p.Current.Value } } catch { }
  try { if ($e.TryGetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern, [ref]$p)) { $v = [string]$p.Current.ToggleState } elseif ($e.TryGetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern, [ref]$p) -and $p.Current.IsSelected) { $v = 'Selected' } elseif ($v -eq '' -and $e.TryGetCurrentPattern([System.Windows.Automation.RangeValuePattern]::Pattern, [ref]$p)) { $v = [string]$p.Current.Value } } catch { }
  $names = ''
  try { $names = (($e.GetSupportedPatterns() | ForEach-Object { $_.ProgrammaticName -replace 'PatternIdentifiers.Pattern', '' }) -join ' ') } catch { }
  $script:rows += ,@($d, ($i.ControlType.ProgrammaticName -replace 'ControlType.', ''), $i.Name, $i.AutomationId, $i.ClassName, $v, $i.IsEnabled, $i.BoundingRectangle.ToString(), $names)
  $c = $walker.GetFirstChild($e)
  while ($c -ne $null) { Read-Node $c ($d + 1); try { $c = $walker.GetNextSibling($c) } catch { break } }
}
function Get-Rows { $script:rows = @(); $script:n = 0; foreach ($w in $win) { Read-Node $w 0 }; return ,$script:rows }
if ($q.mode -eq 'act') {
  $C = [System.Windows.Automation.PropertyCondition]
  $cond = if ($q.id) { New-Object System.Windows.Automation.PropertyCondition($A::AutomationIdProperty, [string]$q.id) } else { New-Object System.Windows.Automation.PropertyCondition($A::NameProperty, [string]$q.name) }
  $e = $null
  foreach ($w in $win) { $e = $w.FindFirst($T::Descendants, $cond); if ($e) { break } }
  if (-not $e) { throw 'Element introuvable.' }
  $before = Get-Rows
  $p = $null
  if ($q.value -ne $null) { if (-not $e.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$p)) { throw 'Cet element ne prend pas de valeur.' }; $p.SetValue([string]$q.value) }
  elseif ($e.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$p)) { $p.Invoke() }
  elseif ($e.TryGetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern, [ref]$p)) { $p.Toggle() }
  elseif ($e.TryGetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern, [ref]$p)) { $p.Select() }
  elseif ($e.TryGetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern, [ref]$p)) { if ($p.Current.ExpandCollapseState -eq 'Collapsed') { $p.Expand() } else { $p.Collapse() } }
  else { throw 'Cet element n a pas d action.' }
  Start-Sleep -Milliseconds ([int]$q.wait)
  ConvertTo-Json -Compress -Depth 4 -InputObject @{ before = $before; after = (Get-Rows) }; return
}
if ([int]$q.wait -gt 0) { $before = Get-Rows; Start-Sleep -Milliseconds ([int]$q.wait); ConvertTo-Json -Compress -Depth 4 -InputObject @{ before = $before; after = (Get-Rows) }; return }
ConvertTo-Json -Compress -Depth 4 -InputObject @{ after = (Get-Rows) }
`;
export interface UiQuery { mode: 'windows' | 'tree' | 'act'; pid?: number; title?: string; id?: string; name?: string; value?: string; wait?: number; max?: number }
const toNode = (r: any[]): UiNode => ({ depth: r[0], type: r[1] ?? '', name: r[2] ?? '', id: r[3] ?? '', cls: r[4] ?? '', value: r[5] ?? '', enabled: r[6] !== false, box: r[7] ?? '', patterns: r[8] ?? '' });
export async function winUi(q: UiQuery, signal?: AbortSignal): Promise<any> {
  if (process.platform !== 'win32') throw new Error('UI Automation n’existe que sous Windows (ailleurs : outil federate, REA d’origine pour macOS).');
  const r = await run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', SCRIPT], { signal, timeoutMs: 60_000 + (q.wait ?? 0), max: 32 << 20, input: JSON.stringify({ max: 2000, wait: 0, ...q }) });
  const m = r.err.replace(/\r/g, '').split('\n').map((s) => s.trim()).filter(Boolean)[0];
  if (!r.out.trim()) throw new Error(m ?? 'UI Automation n’a rien rendu.');
  let j: any;
  try { j = JSON.parse(r.out.trim()); } catch { throw new Error(`réponse illisible : ${r.out.slice(0, 200)}`); }
  if (q.mode === 'windows') return j;
  return { after: (j.after ?? []).map(toNode), ...(j.before ? { before: j.before.map(toNode) } : {}) };
}
export const uiLine = (n: UiNode) => `${'  '.repeat(n.depth)}${n.type}${n.name ? ` « ${n.name.slice(0, 80)} »` : ''}${n.id ? ` #${n.id}` : ''}${n.value ? ` = ${n.value.slice(0, 80)}` : ''}${n.enabled ? '' : ' (inactif)'}`;
/** Éléments apparus, disparus ou dont la valeur a changé. */
export function uiDiff(a: UiNode[], b: UiNode[]): { apparus: string[]; disparus: string[]; modifies: string[] } {
  const key = (n: UiNode) => (n.id && !/^d+$/.test(n.id) ? `${n.type}|${n.id}|${n.cls}` : `${n.type}|${n.name}|${n.cls}`), A = new Map<string, UiNode[]>(), B = new Map<string, UiNode[]>(), out = { apparus: [] as string[], disparus: [] as string[], modifies: [] as string[] };
  for (const n of a) A.set(key(n), [...(A.get(key(n)) ?? []), n]);
  for (const n of b) B.set(key(n), [...(B.get(key(n)) ?? []), n]);
  for (const [k, l] of B) { const o = A.get(k) ?? []; l.forEach((n, i) => { if (!o[i]) out.apparus.push(uiLine({ ...n, depth: 0 })); else if (o[i].value !== n.value || o[i].name !== n.name || o[i].enabled !== n.enabled) out.modifies.push(`${uiLine({ ...o[i], depth: 0 })} → ${uiLine({ ...n, depth: 0 })}`); }); }
  for (const [k, l] of A) { const o = B.get(k) ?? []; for (const n of l.slice(o.length)) out.disparus.push(uiLine({ ...n, depth: 0 })); }
  return out;
}
