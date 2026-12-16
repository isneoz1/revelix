// Package managers of every language: manifests and lock files read by “package”, exact versions given to “sbom”.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { data, put, text, zip } from './helpers.ts';
import { manifestInfo } from '../src/formats/manifests.ts';
import { isLockfile, lockedComponents, npmName } from '../src/formats/lockfiles.ts';

/** File, text, then “name version” expected (and the package address when the registry has one). */
const LOCKS: [string, string, string[], string?][] = [
  ['bun.lock', '{\n "lockfileVersion": 1,\n "workspaces": {"": {"name": "demo"}},\n "packages": {\n  "react": ["react@18.2.0", "", {}, "sha512-x"],\n  "@types/node": ["@types/node@20.1.0", "", {}, "sha512-y"],\n }\n}', ['react 18.2.0', '@types/node 20.1.0'], 'pkg:npm/react@18.2.0'],
  ['deno.lock', '{"version":"4","specifiers":{"npm:chalk@5":"5.3.0"},"jsr":{"@std/assert@1.0.0":{"integrity":"x"}},"npm":{"chalk@5.3.0":{"integrity":"y"},"react-dom@18.2.0_react@18.2.0":{"integrity":"z"}}}', ['chalk 5.3.0', 'react-dom 18.2.0', '@std/assert 1.0.0'], 'pkg:npm/chalk@5.3.0'],
  ['mix.lock', '%{\n  "cowboy": {:hex, :cowboy, "2.9.0", "865dd8b6607e14cf03282e10e934023a1bd8be6f6bacf921a7e2a96d800cd452", [:make, :rebar3], [], "hexpm", "2c729f934b4e1aa149aff882f57c6372c15399a20d54f65c8d67bef583021bde"},\n  "x": {:git, "https://example.org/x.git", "0123456789abcdef", []},\n}', ['cowboy 2.9.0', 'x 0123456789abcdef'], 'pkg:hex/cowboy@2.9.0'],
  ['rebar.lock', '{"1.2.0",\n[{<<"cowlib">>,{pkg,<<"cowlib">>,<<"2.11.0">>},1}]}.\n', ['cowlib 2.11.0'], 'pkg:hex/cowlib@2.11.0'],
  ['Manifest.toml', 'julia_version = "1.9.0"\nmanifest_format = "2.0"\n\n[[deps.JSON]]\ndeps = ["Dates"]\nuuid = "682c06a0-de6a-54ab-a142-c8b1cf79cde6"\nversion = "0.21.4"\n\n[[deps.Dates]]\nuuid = "ade2ca70"\n', ['JSON 0.21.4', 'Dates'], 'pkg:julia/JSON@0.21.4?uuid=682c06a0-de6a-54ab-a142-c8b1cf79cde6'],
  ['manifest.toml', 'packages = [\n  { name = "gleam_stdlib", version = "0.34.0", build_tools = ["gleam"], requirements = [], source = "hex" },\n]\n', ['gleam_stdlib 0.34.0'], 'pkg:hex/gleam_stdlib@0.34.0'],
  ['project.assets.json', '{"version":3,"targets":{"net8.0":{}},"libraries":{"Newtonsoft.Json/13.0.1":{"type":"package"},"App.Core/1.0.0":{"type":"project"}}}', ['Newtonsoft.Json 13.0.1'], 'pkg:nuget/Newtonsoft.Json@13.0.1'],
  ['paket.lock', 'NUGET\n  remote: https://api.nuget.org/v3/index.json\n    FSharp.Core (4.7.2)\n    Suave (2.5.6)\n      FSharp.Core (>= 4.5)\n', ['FSharp.Core 4.7.2', 'Suave 2.5.6'], 'pkg:nuget/Suave@2.5.6'],
  ['conan.lock', '{"version":"0.5","requires":["zlib/1.2.11#ffa77daf83a57094149707928bdce823%1667396813.733"],"build_requires":["cmake/3.25.0"]}', ['zlib 1.2.11', 'cmake 3.25.0'], 'pkg:conan/zlib@1.2.11'],
  ['stack.yaml.lock', 'packages:\n- completed:\n    hackage: aeson-1.5.6.0@sha256:0361c34be3d2ec945201f02501693436fbda10dcc549469481a084b2de22bfe8,4864\n', ['aeson 1.5.6.0'], 'pkg:hackage/aeson@1.5.6.0'],
  ['cabal.project.freeze', 'active-repositories: hackage.haskell.org:merge\nconstraints: any.aeson ==2.1.0.0,\n             any.base ==4.17.0.0\n', ['aeson 2.1.0.0', 'base 4.17.0.0'], 'pkg:hackage/base@4.17.0.0'],
  ['renv.lock', '{"R":{"Version":"4.2.0"},"Packages":{"ggplot2":{"Package":"ggplot2","Version":"3.3.5","Source":"Repository"}}}', ['ggplot2 3.3.5'], 'pkg:cran/ggplot2@3.3.5'],
  ['cpanfile.snapshot', '# carton snapshot format: version 1.0\nDISTRIBUTIONS\n  Class-Inspector-1.36\n    pathname: P/PL/PLICEASE/Class-Inspector-1.36.tar.gz\n    provides:\n      Class::Inspector 1.36\n', ['Class-Inspector 1.36'], 'pkg:cpan/Class-Inspector@1.36'],
  ['luarocks.lock', 'return {\n   dependencies = {\n      ["lua-cjson"] = "2.1.0.10-1",\n      penlight = "1.13.1-1"\n   }\n}\n', ['lua-cjson 2.1.0.10-1', 'penlight 1.13.1-1'], 'pkg:luarocks/penlight@1.13.1-1'],
  ['dub.selections.json', '{"fileVersion":1,"versions":{"vibe-d":"0.9.4"}}', ['vibe-d 0.9.4']],
  ['nimble.lock', '{"version":2,"packages":{"jsony":{"version":"1.1.5","url":"https://example.org/jsony"}}}', ['jsony 1.1.5']],
  ['shard.lock', 'version: 2.0\nshards:\n  kemal:\n    git: https://example.org/kemal.git\n    version: 1.1.0\n\n  radix:\n    git: https://example.org/radix.git\n    version: 0.4.1\n', ['kemal 1.1.0', 'radix 0.4.1']],
  ['elm.json', '{"type":"application","elm-version":"0.19.1","dependencies":{"direct":{"elm/browser":"1.0.2"},"indirect":{"elm/url":"1.0.0"}}}', ['elm/browser 1.0.2', 'elm/url 1.0.0']],
  ['Cartfile.resolved', 'github "Alamofire/Alamofire" "5.4.3"\n', ['Alamofire/Alamofire 5.4.3']],
  ['conda-lock.yml', 'version: 1\npackage:\n- name: _libgcc_mutex\n  version: \'0.1\'\n  manager: conda\n  platform: linux-64\n- name: requests\n  version: 2.31.0\n  manager: pip\n', ['_libgcc_mutex 0.1', 'requests 2.31.0'], 'pkg:pypi/requests@2.31.0'],
  ['pixi.lock', 'version: 6\npackages:\n- conda: https://conda.anaconda.org/conda-forge/linux-64/libzlib-1.3.1-hb9d3cd8_2.conda\n- pypi: https://files.pythonhosted.org/packages/ab/idna-3.7-py3-none-any.whl\n', ['libzlib 1.3.1', 'idna 3.7'], 'pkg:pypi/idna@3.7'],
  ['.terraform.lock.hcl', 'provider "registry.terraform.io/hashicorp/aws" {\n  version     = "4.0.0"\n  constraints = "~> 4.0"\n}\n', ['registry.terraform.io/hashicorp/aws 4.0.0']],
  ['Chart.lock', 'dependencies:\n- name: postgresql\n  repository: https://charts.example.org\n  version: 10.3.11\n- name: redis\n  version: 14.8.8\ndigest: sha256:aa\n', ['postgresql 10.3.11', 'redis 14.8.8']],
  ['packages-lock.json', '{"dependencies":{"com.unity.textmeshpro":{"version":"3.0.6","depth":0,"source":"registry"}}}', ['com.unity.textmeshpro 3.0.6']],
  ['oh-package-lock.json5', '{\n  "lockfileVersion": 3,\n  "packages": {\n    "@ohos/hypium@1.0.6": { "name": "@ohos/hypium", "version": "1.0.6", "resolved": "https://example.org/hypium.har" },\n  }\n}', ['@ohos/hypium 1.0.6']],
  ['license.manifest', 'PACKAGE NAME: busybox\nPACKAGE VERSION: 1.35.0\nRECIPE NAME: busybox\nLICENSE: GPL-2.0-only\n\nPACKAGE NAME: zlib\nPACKAGE VERSION: 1.2.12\nLICENSE: Zlib\n', ['busybox 1.35.0', 'zlib 1.2.12']],
  ['Scarb.lock', '# Code generated by scarb\nversion = 1\n\n[[package]]\nname = "openzeppelin"\nversion = "0.8.0"\n', ['openzeppelin 0.8.0']],
  ['foo.opam.locked', 'opam-version: "2.0"\nname: "foo"\nversion: "1.0"\ndepends: [\n  "astring" {= "0.8.5"}\n  "dune" {= "3.0.2"}\n]\n', ['astring 0.8.5', 'dune 3.0.2'], 'pkg:opam/dune@3.0.2'],
];
test('lock files: exact versions of every package manager', () => {
  for (const [file, text, expected, purl] of LOCKS) {
    const r = manifestInfo(file, text); assert.ok(r, file); assert.deepEqual(r.dependencies.map((d: any) => [d.name, d.version].filter(Boolean).join(' ')), expected, file);
    assert.ok(isLockfile(file), `${file} gives exact versions`); if (purl) assert.ok(lockedComponents(file, r).some((c) => c.purl === purl), `${file}: ${purl} in ${JSON.stringify(lockedComponents(file, r))}`);
  }
});
/** Manifests: identity and dependencies as written. */
const MANIFESTS: [string, string, Record<string, any>][] = [
  ['mix.exs', 'defmodule D.MixProject do\n  def project, do: [app: :demo, version: "0.2.0", elixir: "~> 1.14"]\n  defp deps, do: [{:phoenix, "~> 1.7"}]\nend\n', { name: 'demo', version: '0.2.0', dependencies: [{ name: 'phoenix', version: '~> 1.7' }] }],
  ['demo.cabal', 'cabal-version: 2.4\nname:          demo\nversion:       0.1.0.0\nlibrary\n    build-depends:    base ^>=4.14, text\n                    , containers >= 0.6 && < 0.7\n    hs-source-dirs: src\n', { name: 'demo', version: '0.1.0.0', dependencies: [{ name: 'base', version: '^>=4.14' }, { name: 'text', version: undefined }, { name: 'containers', version: '>= 0.6 && < 0.7' }] }],
  ['build.sbt', 'name := "demo"\nversion := "1.0"\nscalaVersion := "3.3.0"\nlibraryDependencies += "org.typelevel" %% "cats-core" % "2.9.0"\n', { name: 'demo', scala: '3.3.0', dependencies: [{ name: 'org.typelevel:cats-core', version: '2.9.0' }] }],
  ['libs.versions.toml', '[versions]\nkotlin = "1.9.0"\n\n[libraries]\nstdlib = { module = "org.jetbrains.kotlin:kotlin-stdlib", version.ref = "kotlin" }\nokio = "com.squareup.okio:okio:3.5.0"\n\n[plugins]\nx = { id = "y", version = "1" }\n', { dependencies: [{ name: 'org.jetbrains.kotlin:kotlin-stdlib', version: '1.9.0' }, { name: 'com.squareup.okio:okio', version: '3.5.0' }] }],
  ['project.clj', '(defproject demo "0.1.0"\n  :dependencies [[org.clojure/clojure "1.11.1"] [compojure "1.7.0"]])\n', { name: 'demo', version: '0.1.0', dependencies: [{ name: 'org.clojure:clojure', version: '1.11.1' }, { name: 'compojure:compojure', version: '1.7.0' }] }],
  ['DESCRIPTION', 'Package: demo\nVersion: 1.2\nLicense: MIT\nImports:\n    rlang (>= 1.0),\n    utils\nSuggests: testthat\n', { name: 'demo', version: '1.2', dependencies: [{ name: 'rlang', version: '>= 1.0' }, { name: 'utils', version: undefined }] }],
  ['demo.nimble', 'version       = "0.1.0"\nlicense       = "MIT"\nrequires "nim >= 1.6.0", "jsony"\n', { name: 'demo', version: '0.1.0', dependencies: [{ name: 'nim', version: '>= 1.6.0' }, { name: 'jsony', version: undefined }] }],
  ['build.zig.zon', '.{\n    .name = "demo",\n    .version = "0.0.1",\n    .dependencies = .{\n        .zlib = .{\n            .url = "https://example.org/zlib/archive/v1.3.1.tar.gz",\n            .hash = "12",\n        },\n    },\n}\n', { name: 'demo', version: '0.0.1', dependencies: [{ name: 'zlib', version: '1.3.1', scope: 'https://example.org/zlib/archive/v1.3.1.tar.gz' }] }],
  ['demo-1.0-1.rockspec', 'package = "demo"\nversion = "1.0-1"\ndependencies = {\n   "lua >= 5.1",\n   "lpeg"\n}\n', { name: 'demo', version: '1.0-1', dependencies: [{ name: 'lua', version: '>= 5.1' }, { name: 'lpeg', version: undefined }] }],
  ['MODULE.bazel', 'module(name = "demo", version = "1.0")\nbazel_dep(name = "rules_go", version = "0.39.1")\n', { name: 'demo', version: '1.0', dependencies: [{ name: 'rules_go', version: '0.39.1' }] }],
  ['Dockerfile', 'FROM --platform=linux/amd64 golang:1.22 AS build\nRUN curl -O https://example.org/a.tgz\nFROM alpine@sha256:aa\nCOPY --from=build /a /a\nFROM build\nUSER nobody\nCMD ["/a"]\n', { user: 'nobody', entry: '["/a"]', downloads: ['https://example.org/a.tgz'], dependencies: [{ name: 'golang', version: '1.22' }, { name: 'alpine', version: 'sha256:aa' }] }],
  ['docker-compose.yml', 'services:\n  db:\n    image: registry.example.org:5000/postgres:13\n', { dependencies: [{ name: 'registry.example.org:5000/postgres', version: '13' }] }],
  ['ci.yml', 'name: CI\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n', { name: 'CI', dependencies: [{ name: 'actions/checkout', version: 'v4' }] }],
  ['library.properties', 'name=Servo\nversion=1.1.8\narchitectures=avr,sam\ndepends=Wire\n', { name: 'Servo', version: '1.1.8', dependencies: [{ name: 'Wire' }] }],
  ['platformio.ini', '[env:uno]\nplatform = atmelavr\nboard = uno\nlib_deps =\n  bblanchon/ArduinoJson @ ^6.21.2\n  Wire\n', { boards: ['uno'], dependencies: [{ name: 'bblanchon/ArduinoJson', version: '^6.21.2' }, { name: 'Wire', version: undefined }] }],
  ['demo.app', '{application, demo,\n [{description, "Demo"},\n  {vsn, "1.0.0"},\n  {applications, [kernel, stdlib]}]}.\n', { name: 'demo', version: '1.0.0', dependencies: [{ name: 'kernel' }, { name: 'stdlib' }] }],
  ['demo.spdx', 'SPDXVersion: SPDX-2.3\nDocumentName: demo\n\nPackageName: zlib\nPackageVersion: 1.3\nPackageLicenseConcluded: Zlib\n', { subject: 'demo', dependencies: [{ name: 'zlib', version: '1.3', scope: 'Zlib' }] }],
  ['alire.toml', 'name = "demo"\nversion = "0.1.0"\n\n[[depends-on]]\ngnatcoll = "^23.0.0"\n', { name: 'demo', dependencies: [{ name: 'gnatcoll', version: '^23.0.0' }] }],
  ['fpm.toml', 'name = "demo"\nversion = "0.1.0"\n[dependencies]\nstdlib = { git = "https://example.org/stdlib", tag = "v0.2.1" }\n', { name: 'demo', dependencies: [{ name: 'stdlib', version: 'v0.2.1' }] }],
  ['v.mod', "Module {\n\tname: 'demo'\n\tversion: '0.0.1'\n\tdependencies: ['ui']\n}\n", { name: 'demo', version: '0.0.1', dependencies: [{ name: 'ui' }] }],
  ['META6.json', '{"name":"Demo","version":"0.1","provides":{"Demo":"lib/Demo.rakumod"},"depends":["JSON::Fast"]}', { name: 'Demo', dependencies: [{ name: 'JSON::Fast' }] }],
];
test('manifests: identity and dependencies in every language', async () => {
  for (const [file, text, expected] of MANIFESTS) { const r = manifestInfo(file, text); assert.ok(r, file); for (const [k, v] of Object.entries(expected)) assert.deepEqual(r[k], v, `${file}: ${k}`); }
  assert.equal((await data('package', { target: put('lk/mix.exs', MANIFESTS[0][1]) })).name, 'demo');
});
test('sbom: lock files, installed packages and web libraries of an archive', async () => {
  const f = put('lk/app.zip', zip({
    'app/package-lock.json': JSON.stringify({ lockfileVersion: 3, name: 'demo', packages: { '': {}, 'node_modules/lodash': { version: '4.17.20' }, 'node_modules/jest': { version: '29.0.0', dev: true } } }),
    'app/requirements.txt': 'flask==2.0.1\nrequests>=2.0\n', 'usr/lib/ruby/gems/3.0.0/specifications/rack-2.2.3.gemspec': 'Gem::Specification.new do |s|\n  s.name = "rack".freeze\n  s.version = "2.2.3"\n  s.licenses = ["MIT".freeze]\nend\n',
    'app/vendor/composer/installed.json': '{"packages":[{"name":"monolog/monolog","version":"v2.3.5","license":["MIT"]}]}', 'site/library/rlang/DESCRIPTION': 'Package: rlang\nVersion: 1.1.0\nLicense: MIT\nBuilt: R 4.2.0; ; 2023-01-01; unix\n',
    'www/index.html': '<script src="https://code.jquery.com/jquery-3.4.0.min.js"></script><link href="//cdn.jsdelivr.net/npm/bootstrap@4.3.1/dist/css/bootstrap.min.css" rel=stylesheet>', 'www/vue.js': '/*!\n * Vue.js v2.6.14\n * (c) 2014-2021 Evan You\n */\n(function(){})()', 'www/wp-includes/version.php': "<?php\n$wp_version = '6.4.2';\n",
  })), r = JSON.parse((await text('sbom', { target: f, format: 'cyclonedx' })).split('\n}\n')[0] + '}'), all = new Map<string, any>(r.components.map((c: any) => [c.purl ?? `${c.name}@${c.version}`, c]));
  for (const p of ['pkg:npm/lodash@4.17.20', 'pkg:npm/jest@29.0.0', 'pkg:pypi/flask@2.0.1', 'pkg:gem/rack@2.2.3', 'pkg:composer/monolog/monolog@2.3.5', 'pkg:cran/rlang@1.1.0', 'pkg:npm/jquery@3.4.0', 'pkg:npm/bootstrap@4.3.1', 'pkg:npm/vue@2.6.14', 'WordPress@6.4.2']) assert.ok(all.has(p), `${p} in ${[...all.keys()].join(', ')}`);
  assert.ok(![...all.keys()].some((k) => /requests/.test(k)), 'a range is not a version');
});
test('sbom: a HarmonyOS library names itself and its libraries', async () => {
  const f = put('lk/lib.har', zip({ 'oh-package.json5': "{ name: '@demo/ui', version: '1.2.3', license: 'MIT', dependencies: { '@ohos/lottie': '2.0.0' } }" })), r = await data('sbom', { target: f });
  assert.match(JSON.stringify(r), /@demo\/ui/); assert.match(JSON.stringify(r), /1\.2\.3/);
});
test('names printed by web libraries lead to their npm package', () => { assert.equal(npmName('jQuery'), 'jquery'); assert.equal(npmName('Vue.js'), 'vue'); assert.equal(npmName('AngularJS'), 'angular'); assert.equal(npmName('My own thing'), undefined); });
