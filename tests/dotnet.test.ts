// WPF documents back to XAML, and what a .NET program asks of its environment.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { inflateRawSync } from 'node:zlib';
import { baml } from '../src/managed/baml.ts';
import { B, HEAD, bamlBytes, rec, sized } from './baml.ts';
import { data, put, text } from './helpers.ts';

/** Compiled by scripts/dev/netfixture.ts, where its source is. */
const DEMO = inflateRawSync(Buffer.from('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', 'base64'));

test('a WPF document comes back as XAML, with the handlers of the generated code', async () => {
  const f = put('Demo.exe', DEMO), list = await data('dotnet', { target: f, view: 'xaml' });
  assert.deepEqual(list[0].named, ['okButton: Button']);
  assert.deepEqual(list[0].events, ['Button “okButton” · Click → OnOk', 'Button · Click → OnCancel']);
  const x = await text('dotnet', { target: f, view: 'xaml', name: 'main' });
  for (const s of ['x:Class="Demo.Main"', '<Window.Resources>', '<SolidColorBrush x:Key="accent" Color="#80FF3344" />', '<Style TargetType="{x:Type Button}" />', '<Grid Background="{StaticResource accent}">', '<Grid Grid.Row="1" />', 'Content="{}{literal} &amp; &quot;quoted&quot;" Click="OnOk"', '<Button Click="OnCancel">Cancel</Button>']) assert.ok(x.includes(s), `${s} missing from ${x}`);
  assert.match(await text('dotnet', { target: f }), /wpf_documents: 1/);
});

test('a loose .baml file is decoded, and what cannot be read is said', async () => {
  const f = put('page.baml', bamlBytes()), o = await text('decode', { target: f });
  assert.match(o, /<SolidColorBrush x:Key="accent"/);
  assert.match(o, /x:ConnectionId="1"/);
  const cut = baml(bamlBytes().subarray(0, -6));
  assert.ok(cut.problems.length > 0, 'a cut document must say so');
  const odd = baml(Buffer.concat([HEAD, rec(1, Buffer.alloc(6)), rec(3, B.u16(-254), Buffer.from([0])), sized(5, B.u16(-63), B.str('2')), sized(6, B.u16(-63), B.u16(999), Buffer.from([1, 2])), rec(4), rec(2)]));
  assert.match(odd.xaml, /^<Grid xmlns="[^"]+" Grid\.Row="2" Grid\.Row="0x0102" \/>$/);
  assert.match(odd.problems.join(), /binary by 999/);
});

test('enumerations, their arguments, GUIDs, options and keys of a .NET program', async () => {
  const f = put('Demo2.exe', DEMO), o = await data('dotnet', { target: f, view: 'features' });
  assert.deepEqual(o.enums.map((e: any) => [e.enum, e.underlying, e.flags ?? e.flag]).sort()[1].slice(0, 2), ['Demo.ToolKind', 'int']);
  const a = await data('dotnet', { target: f, view: 'features', name: 'enum_arguments' });
  assert.deepEqual(a.map((x: any) => `${x.enum}=${x.value} in ${x.method}`).sort(), ['Demo.Access=Admin in Demo.Main.OnCancel', 'Demo.Access=Read | Write in Demo.Main.OnOk', 'Demo.ToolKind=Hammer in Demo.Main.OnCancel', 'Demo.ToolKind=Saw in Demo.Main.OnOk']);
  const g = await data('dotnet', { target: f, view: 'features', name: 'guids' });
  assert.deepEqual(g.map((x: any) => `${x.guid} ${x.how}`).sort(), ['0f8fad5b-d9cb-469f-a165-70867728950e text', '11223344-5566-7788-0102-030405060708 built from numbers', '6f9619ff-8b86-d011-b42d-00c04fc964ff attribute']);
  assert.deepEqual((await data('dotnet', { target: f, view: 'features', name: 'options' })).map((x: any) => x.option), ['--expert', '/quiet']);
  assert.equal((await data('dotnet', { target: f, view: 'features', name: 'keys_read' }))[0].key, 'DEMO_HOME');
});

test('a .proto source comes back from the descriptor embedded in .NET code', async () => {
  const o = await text('protobuf_schemas', { target: put('Demo3.exe', DEMO) });
  assert.match(o, /package demo;[\s\S]*message One \{\s*int32 count = 1;/);
});

test('the .NET export writes the sources and the documents', async () => {
  const dir = put('out/keep.txt', 'x').replace(/keep\.txt$/, 'demo');
  const o = await data('dotnet', { target: put('Demo4.exe', DEMO), view: 'export', out: dir });
  assert.equal(o.xaml_documents, 1);
  assert.ok(existsSync(`${dir}/main.xaml`) && /x:Class="Demo.Main"/.test(readFileSync(`${dir}/main.xaml`, 'utf8')));
});
