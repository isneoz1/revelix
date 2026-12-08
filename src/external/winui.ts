// Graphical interface of a Windows program through UI Automation: element tree, changes, action on an element.
import { run } from './process.ts';
import { cutText, plural } from '../util/cut.ts';

export interface UiNode { depth: number; type: string; name: string; id: string; cls: string; value: string; enabled: boolean; box: string; patterns: string }
// The script receives its parameters on standard input (JSON): no text is inserted into the code.
const SCRIPT = String.raw`
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, UIAutomationProvider, WindowsBase
# Under PowerShell, the automatic loading of the providers fails (no entry assembly): they are registered by hand.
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
if ($win.Count -eq 0) { throw 'No matching window.' }
$walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
$script:n = 0; $script:capped = 0; $script:deep = 0
function Read-Node($e, $d) {
  if ($script:n -ge [int]$q.max) { $script:capped++; return }
  if ($d -gt 40) { $script:deep++; return }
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
  if (-not $e) { throw 'Element not found.' }
  $before = Get-Rows
  $p = $null
  if ($q.value -ne $null) { if (-not $e.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$p)) { throw 'This element does not take a value.' }; $p.SetValue([string]$q.value) }
  elseif ($e.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$p)) { $p.Invoke() }
  elseif ($e.TryGetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern, [ref]$p)) { $p.Toggle() }
  elseif ($e.TryGetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern, [ref]$p)) { $p.Select() }
  elseif ($e.TryGetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern, [ref]$p)) { if ($p.Current.ExpandCollapseState -eq 'Collapsed') { $p.Expand() } else { $p.Collapse() } }
  else { throw 'This element has no action.' }
  Start-Sleep -Milliseconds ([int]$q.wait)
  $after = Get-Rows
  ConvertTo-Json -Compress -Depth 4 -InputObject @{ before = $before; after = $after; capped = $script:capped; deep = $script:deep }; return
}
if ([int]$q.wait -gt 0) { $before = Get-Rows; Start-Sleep -Milliseconds ([int]$q.wait); $after = Get-Rows; ConvertTo-Json -Compress -Depth 4 -InputObject @{ before = $before; after = $after; capped = $script:capped; deep = $script:deep }; return }
$after = Get-Rows
ConvertTo-Json -Compress -Depth 4 -InputObject @{ after = $after; capped = $script:capped; deep = $script:deep }
`;
export interface UiQuery { mode: 'windows' | 'tree' | 'act'; pid?: number; title?: string; id?: string; name?: string; value?: string; wait?: number; max?: number }
const toNode = (r: any[]): UiNode => ({ depth: r[0], type: r[1] ?? '', name: r[2] ?? '', id: r[3] ?? '', cls: r[4] ?? '', value: r[5] ?? '', enabled: r[6] !== false, box: r[7] ?? '', patterns: r[8] ?? '' });
export async function winUi(q: UiQuery, signal?: AbortSignal): Promise<any> {
  if (process.platform !== 'win32') throw new Error('UI Automation only exists on Windows (elsewhere: federate tool, original REA for macOS).');
  const r = await run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', SCRIPT], { signal, timeoutMs: 60_000 + (q.wait ?? 0), max: 32 << 20, input: JSON.stringify({ max: 2000, wait: 0, ...q }) });
  const m = r.err.replace(/\r/g, '').split('\n').map((s) => s.trim()).filter(Boolean)[0];
  if (!r.out.trim()) throw new Error(m ?? 'UI Automation returned nothing.');
  let j: any;
  try { j = JSON.parse(r.out.trim()); } catch { throw new Error(`unreadable response: ${cutText(r.out, 300)}`); }
  if (q.mode === 'windows') return j;
  return { after: (j.after ?? []).map(toNode), ...(j.before ? { before: j.before.map(toNode) } : {}), capped: Number(j.capped ?? 0), deep: Number(j.deep ?? 0) };
}
/** What the interface reading left out, in sentences (element cap, depth). */
export const uiLimits = (r: { capped?: number; deep?: number }, max = 2000): string[] => [...(r.capped ? [`${plural(r.capped, 'element')} beyond the first ${max} not read`] : []), ...(r.deep ? [`${plural(r.deep, 'element')} deeper than 40 levels not read`] : [])];
export const uiLine = (n: UiNode) => `${'  '.repeat(n.depth)}${n.type}${n.name ? ` “${cutText(n.name, 120)}”` : ''}${n.id ? ` #${n.id}` : ''}${n.value ? ` = ${cutText(n.value, 120)}` : ''}${n.enabled ? '' : ' (disabled)'}`;
/** Elements that appeared, disappeared or whose value changed. */
export function uiDiff(a: UiNode[], b: UiNode[]): { added: string[]; removed: string[]; modified: string[] } {
  const key = (n: UiNode) => (n.id && !/^d+$/.test(n.id) ? `${n.type}|${n.id}|${n.cls}` : `${n.type}|${n.name}|${n.cls}`), A = new Map<string, UiNode[]>(), B = new Map<string, UiNode[]>(), out = { added: [] as string[], removed: [] as string[], modified: [] as string[] };
  for (const n of a) A.set(key(n), [...(A.get(key(n)) ?? []), n]);
  for (const n of b) B.set(key(n), [...(B.get(key(n)) ?? []), n]);
  for (const [k, l] of B) { const o = A.get(k) ?? []; l.forEach((n, i) => { if (!o[i]) out.added.push(uiLine({ ...n, depth: 0 })); else if (o[i].value !== n.value || o[i].name !== n.name || o[i].enabled !== n.enabled) out.modified.push(`${uiLine({ ...o[i], depth: 0 })} → ${uiLine({ ...n, depth: 0 })}`); }); }
  for (const [k, l] of A) { const o = B.get(k) ?? []; for (const n of l.slice(o.length)) out.removed.push(uiLine({ ...n, depth: 0 })); }
  return out;
}
