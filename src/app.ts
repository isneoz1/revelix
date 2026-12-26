// Builds the complete tool registry and the session.
import './util/env.ts'; // first: regular-expression guard, old REA2_* variables
import { Registry } from './core/registry.ts';
import { Session } from './core/session.ts';
import { Db } from './core/db.ts';
import { sessionTools, metaTools } from './tools/def-session.ts';
import { nativeTools } from './tools/def-native.ts';
import { rustTools, rustHooks } from './tools/def-rust.ts';
import { managedTools } from './tools/def-managed.ts';
import { formatTools } from './tools/def-format.ts';
import { diffTools } from './tools/def-diff.ts';
import { symbolTools } from './tools/def-symbols.ts';
import { exportTools } from './tools/def-export.ts';
import { cpuTools } from './tools/def-cpu.ts';
import { hiddenTools } from './tools/def-hidden.ts';
import { sigTools } from './tools/def-sigs.ts';
import { transformTools } from './tools/def-transform.ts';
import { structTools } from './tools/def-struct.ts';
import { keyTools } from './tools/def-keys.ts';
import { trustTools } from './tools/def-trust.ts';
import { behaviorTools } from './tools/def-behavior.ts';
import { firmwareTools } from './tools/def-firmware.ts';
import { hardwareTools, restoreChip } from './tools/def-hardware.ts';
import { dynamicTools } from './tools/def-dynamic.ts';
import { triageTools } from './tools/def-triage.ts';
import { iosTools } from './tools/def-ios.ts';
import { navTools } from './tools/def-nav.ts';
import { appTools } from './tools/def-app.ts';
import { format2Tools } from './tools/def-format2.ts';
import { externalTools } from './tools/def-external.ts';
import { controlTools } from './tools/def-control.ts';
import { bytecodeTools } from './tools/def-bytecode.ts';
import { modelTools } from './tools/def-model.ts';
import { webTools } from './tools/def-web.ts';
import { dartTools } from './tools/def-dart.ts';
import { forwarder } from './tools/own.ts';
import { loadSettings } from './core/settings.ts';
import { autoDebug } from './native/debuginfo.ts';

export function createRegistry(): Registry {
  const reg = new Registry();
  reg.add(...sessionTools, ...nativeTools, ...navTools, ...appTools, ...symbolTools, ...exportTools, ...cpuTools, ...hiddenTools, ...sigTools, ...transformTools, ...structTools, ...keyTools, ...trustTools, ...behaviorTools, ...firmwareTools, ...hardwareTools, ...dynamicTools, ...rustTools, ...managedTools, ...iosTools, ...formatTools, ...format2Tools, ...modelTools, ...webTools, ...dartTools, ...bytecodeTools, ...diffTools, ...externalTools);
  reg.add(...triageTools(reg), ...controlTools(reg));
  reg.add(...metaTools(reg));
  reg.forward = forwarder(reg);
  return reg;
}
export function createSession(opts: { db?: string; cwd?: string } = {}): Session {
  loadSettings();
  const s = new Session(opts.db ? new Db(opts.db) : new Db(), opts.cwd);
  rustHooks(s);
  s.preAnalysis.push((t, p) => { autoDebug(t, p); });
  s.postAnalysis.push((t, an) => { restoreChip(t, an); });
  return s;
}
