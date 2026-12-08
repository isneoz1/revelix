# Parity with REA 6.10.1 and 7.0.0

Each tool of the original REA (274: the 263 of version 6.10.1 and the 11 added by 7.0.0) and what replaces it in Revelix. Table checked by `tests/parity.test.ts`: the tools, views and actions cited exist.

- carried over natively: 255
- reachable through federation or an installed external software: 7
- not carried over: 12 (Cutter sessions, agentenv build machines)

The tools that are not carried over or indirect stay usable by mounting the original REA: `federate` (action `add`), if the software they need (JEB, Cutter, agentenv…) is installed.

| Original tool | Revelix |
|---|---|
| `annotate_native_function` | `annotate` |
| `inspect_native_load_image` | `inspect`, `address` |
| `inspect_native_data_type` | `types` |
| `inspect_native_instruction` | `instruction` |
| `resolve_native_call_targets` | `calls` |
| `address_name` | `address` |
| `comment` | `address` |
| `current_address` | `address` |
| `current_procedure` | `function` |
| `current_document` | `targets` |
| `goto_address` | `address` |
| `inline_comment` | `address` |
| `list_bookmarks` | `address` |
| `list_documents` | `targets` |
| `list_names` | `inspect view=symbols` |
| `list_procedures` | `functions` |
| `list_segments` | `inspect view=sections` |
| `list_strings` | `strings` |
| `next_address` | `address step=1` |
| `prev_address` | `address step=-1` |
| `procedure_address` | `address` |
| `procedure_assembly` | `disassemble` |
| `procedure_callees` | `callgraph`, `calls` |
| `procedure_callers` | `xrefs`, `callgraph` |
| `procedure_info` | `function` |
| `read_function_instructions` | `disassemble` |
| `search_bytes` | `search_bytes` |
| `read_bytes` | `read` |
| `address_to_file_offset` | `address` |
| `procedure_references` | `xrefs` |
| `procedure_pseudo_code` | `decompile` |
| `resolve_containing_procedure` | `address` |
| `search_procedures` | `search_code`, `functions` |
| `search_strings` | `strings` |
| `set_address_name` | `annotate` |
| `set_addresses_names` | `annotate batch=…` |
| `set_bookmark` | `annotate bookmark=…` |
| `set_comment` | `annotate` |
| `set_inline_comment` | `annotate` |
| `unset_bookmark` | `annotate` |
| `xrefs` | `xrefs` |
| `inspect_native_dispatch_metadata` | `classes`, `inspect view=objc` |
| `get_objc_classes` | `classes` |
| `get_objc_protocols` | `classes` |
| `batch_decompile` | `decompile` |
| `decompile_all` | `decompile_all` |
| `get_call_graph` | `callgraph` |
| `analyze_swift_types` | `classes` |
| `find_xrefs_to_name` | `xrefs` |
| `binary_overview` | `inspect`, `triage` |
| `analyze_function` | `function` |
| `inspect_native_api` | `function`, `decompile` |
| `trace_feature` | `trace` |
| `trace_call_path` | `callgraph to=…` |
| `trace_native_ui_action` | `trace` |
| `trace_native_values` | `slice` |
| `observe_native_ui` | `process action=ui` (Windows) |
| `capture_native_ui_scenario` | `process action=ui_action` (Windows) |
| `observe_native_calls` | indirect: `console` (lldb, frida) |
| `inspect_macho` | `inspect` |
| `inspect_signature` | `inspect view=certificates` |
| `inspect_plist` | `decode`, `ios view=plist` |
| `list_architectures` | `inspect` |
| `demangle_swift` | `demangle` |
| `inspect_with_objdump` | `inspect`, `disassemble` |
| `execute_rizin_command` | `external_run`, `console` |
| `list_cutter_sessions` | not carried over |
| `cutter_command` | not carried over |
| `start_gdb_session` | `console action=start` |
| `gdb_console` | `console action=send` |
| `gdb_session_status` | `console action=read` |
| `close_gdb_session` | `console action=close` |
| `start_rizin_debug_session` | `console action=start` |
| `rizin_debug_command` | `console action=send` |
| `rizin_debug_session_status` | `console action=read` |
| `close_rizin_debug_session` | `console action=close` |
| `inspect_devicetree` | `decode` |
| `inspect_pe_load_config` | `inspect view=loadconfig` |
| `inspect_binary_hardening` | `hardening` |
| `inspect_native_initializers` | `inspect view=dynamic`, `inspect` |
| `inspect_elf_notes` | `inspect view=notes` |
| `inspect_dwarf_units` | `dwarf` |
| `inspect_elf_debug_link` | `symbols`, `inspect` |
| `inspect_elf_unwind_ranges` | `inspect view=unwind` |
| `inspect_apple_ips` | `windows_artifact` |
| `inspect_kernel_module` | `linux_kernel` |
| `inspect_elf_dependencies` | `deps`, `inspect view=dependencies` |
| `inspect_kernel_build_config` | `linux_kernel` |
| `inspect_byte_entropy` | `scan_embedded entropy=true` |
| `inspect_pe_certificates` | `inspect view=certificates` |
| `inspect_pe_imports` | `inspect view=imports` |
| `inspect_windows_shortcut` | `windows_artifact` |
| `inspect_pe_resources` | `inspect view=resources` |
| `inspect_native_exports` | `inspect view=exports` |
| `inspect_binary_layout` | `inspect` |
| `inspect_recorded_crash` | `windows_artifact as=core` |
| `audit_release_exposure` | `exposure` |
| `inspect_artifact` | `unpack` |
| `extract_artifact` | `unpack action=extract` |
| `decode_interface_builder` | `apple_resources` |
| `inspect_keyed_archive` | `decode` |
| `inspect_asset_catalog` | `apple_resources` |
| `trace_dylib_resolution` | `deps` |
| `inspect_desktop_application` | `app` |
| `inspect_evm_interface` | `evm` |
| `inspect_go_binary` | `go` |
| `inspect_il2cpp_metadata` | `il2cpp` |
| `inspect_model_artifact` | `model` |
| `inspect_gpu_code_objects` | `gpu` |
| `inspect_rust_binary` | `rust_info` |
| `inspect_python_pyc` | `python` |
| `inspect_nuget_nupkg` | `package` |
| `inspect_erlang_beam` | `beam` |
| `inspect_v8_code_cache` | `v8cache` |
| `inspect_maven_gradle_metadata` | `package` |
| `inspect_wasm_artifact` | `wasm` |
| `compare_wasm_interfaces` | `diff` |
| `inspect_apk_signature` | `android view=signature` |
| `inspect_sqlite_database` | `sqlite` |
| `inspect_packet_fields` | indirect: `external_run` (Wireshark) |
| `inspect_packet_capture` | `pcap` |
| `inspect_signal_decoders` | `signal decoder=list` |
| `decode_signal_recording` | `signal` |
| `inspect_managed_artifact` | `dotnet` |
| `inspect_managed_members` | `dotnet view=type` |
| `inspect_managed_native_boundaries` | `dotnet view=pinvoke` |
| `compare_managed_members` | `diff` |
| `verify_managed_native_boundaries` | `check`, `dotnet view=pinvoke` |
| `import_managed_reconstruction` | `dotnet view=export` |
| `project_managed_application_graph` | `appgraph` |
| `inspect_firmware_regions` | `scan_embedded` |
| `extract_firmware` | `extract_firmware` |
| `inspect_uefi_firmware` | `uefi` |
| `extract_uefi_firmware` | `unpack action=extract` |
| `inspect_uefi_nvram` | `uefi view=nvram` |
| `inspect_android_jni_bindings` | `android view=jni` |
| `inspect_android_package` | `android` |
| `search_android_classes` | `android view=classes` |
| `inspect_android_class` | `android view=class` |
| `inspect_android_method` | `android view=smali` |
| `trace_android_references` | `android view=xrefs` |
| `inspect_pcap_client` | indirect: `external` (Wireshark) |
| `inspect_pcap_capture` | `pcap` |
| `identify_flutter_build` | `dart` |
| `inspect_dart_aot` | `dart` |
| `list_frida_devices` | `console` (frida) |
| `list_frida_processes` | `console` (frida) |
| `start_frida_session` | `console` (frida) |
| `load_frida_script` | `console` (frida) |
| `resume_frida_session` | `console` (frida) |
| `unload_frida_script` | `console` (frida) |
| `frida_session_status` | `console action=read` |
| `close_frida_session` | `console action=close` |
| `instrument_with_frida` | `console` (frida) |
| `inspect_apktool_client` | `external` |
| `decode_android_resources` | `android view=resources` |
| `inspect_jeb_client` | indirect: `federate` |
| `open_jeb_project` | indirect: `federate` |
| `list_jeb_units` | indirect: `federate` |
| `decompile_jeb_item` | indirect: `federate` |
| `inspect_adb_client` | `device` |
| `list_adb_devices` | `device` |
| `inspect_adb_device` | `device` |
| `list_adb_packages` | `device` |
| `pull_adb_package` | `device` |
| `read_adb_logcat` | `device` |
| `inspect_adb_package` | `device` |
| `pull_adb_file` | `device` |
| `push_adb_file` | `device` |
| `capture_adb_screen` | `device` |
| `list_adb_processes` | `device` |
| `list_adb_directory` | `device` |
| `list_adb_features` | `device` |
| `list_adb_services` | `device` |
| `inspect_adb_display` | `device` |
| `inspect_adb_window` | `device` |
| `read_adb_setting` | `device` |
| `collect_adb_bugreport` | `device` |
| `resolve_adb_packages` | `device` |
| `install_adb_package` | `device` |
| `uninstall_adb_package` | `device` |
| `start_adb_app` | `device` |
| `start_adb_activity` | `device` |
| `stop_adb_app` | `device` |
| `list_browser_targets` | `browser` |
| `inspect_web_page` | `browser action=inspect` |
| `analyze_web_bundle` | `js` |
| `observe_web_session` | `browser action=observe` |
| `discover_webmcp_tools` | `browser action=webmcp` |
| `compare_web_captures` | `har_diff` |
| `capture_web_screenshot` | `browser action=screenshot` |
| `compare_web_screenshots` | `image_diff` |
| `capture_browser_scenario` | `browser action=scenario` |
| `observe_web_execution` | `browser action=coverage` |
| `inspect_web_event_listeners` | `browser action=listeners` |
| `inspect_web_network_capture` | `har` |
| `list_electron_targets` | `browser` |
| `inspect_electron_page` | `browser action=inspect` |
| `analyze_javascript_application` | `app`, `js view=graph` |
| `reconcile_javascript_runtime` | `browser action=reconcile` |
| `capture_electron_scenario` | `browser action=scenario` |
| `inspect_electron_fuses` | `app` |
| `list_javascript_runtime_targets` | `browser` |
| `observe_javascript_runtime` | `browser action=source` |
| `inspect_analysis_settings` | `settings` |
| `update_analysis_settings` | `settings action=set` |
| `inspect_analysis_view` | `evidence` |
| `inspect_api_contract` | `har` |
| `inspect_ntfs_journal` | `windows_artifact` |
| `inspect_playwright_trace` | `har` |
| `search_guidance` | `guide`, `tools` |
| `guided_workflows` | `guide` |
| `read_guidance_section` | `guide` |
| `trace_application_feature` | `js view=trace`, `trace` |
| `trace_javascript_semantics` | `js view=trace` |
| `compare_application_versions` | `diff` |
| `compare_static_and_observed_endpoints` | `endpoints` |
| `compare_source_to_bundle` | `browser action=reconcile`, `js view=compare` |
| `compare_javascript_export_shapes` | `js view=exports` |
| `build_reconstruction_obligation_ledger` | `progress`, `unknown` |
| `evaluate_reconstruction_coverage` | `progress`, `check` |
| `project_android_application_graph` | `appgraph` |
| `project_apple_application_graph` | `appgraph` |
| `project_harmony_application_graph` | `harmony` |
| `trace_web_source_location` | `js view=sourcemap` |
| `trace_web_module_imports` | `browser action=modules` |
| `export_web_scripts` | `browser action=source` |
| `export_environment_bundle` | `browser action=environment` |
| `recover_javascript_sources` | `js view=unbundle` |
| `start_build_computer` | not carried over |
| `act_on_build_computer` | not carried over |
| `start_build_capture` | not carried over |
| `mark_build_checkpoint` | not carried over |
| `stop_build_capture` | not carried over |
| `export_build_environment` | not carried over |
| `check_build_task` | not carried over |
| `record_build_consent` | not carried over |
| `close_build_computer` | not carried over |
| `measure_build_task` | not carried over |
| `close_binary` | `close` |
| `reset_investigation` | `forget` |
| `binary_session` | `status` |
| `open_binary` | `open` |
| `open_bundle_resources` | `open`, `unpack` |
| `export_evidence_bundle` | `evidence_export` |
| `import_evidence_bundle` | `evidence_import` |
| `capture_process_scenario` | `process action=capture` |
| `compare_process_captures` | `process action=compare` |
| `compare_artifacts` | `diff` |
| `compare_functions` | `diff_function` |
| `compare_bundles` | `evidence_compare` |
| `find_changed_behavior` | `diff`, `process action=compare`, `har_diff` |
| `build_call_path` | `callgraph to=…` |
| `correlate_static_and_runtime` | `coverage`, `endpoints` |
| `verify_reconstruction` | `check` |
| `list_unknowns` | `unknown` |
| `record_unknown` | `unknown add=…` |
| `update_unknown` | `unknown id=…` |
| `verify_unknown_resolution` | `unknown`, `check` |
| `get_evidence_bundle` | `evidence`, `evidence_export` |
| `get_navigation_context` | `address` |
| `inspect_address_context` | `address` |
| `match_native_functions` | `port_names`, `similar` |
| `discover_tools` | `tools` (over MCP: find_tools then call_tool) |
| `inspect_deb_package` | `package` |
| `inspect_esp_nvs` | `firmware view=nvs` |
| `inspect_firmware_vector_table` | `firmware view=vectors`, `firmware view=riscv` |
| `inspect_labview_artifact` | `decode`, `unpack` |
| `inspect_macho_function_starts` | `inspect view=function_starts`, `inspect view=data_in_code` |
| `inspect_oci_image_layout` | `package path=…` |
| `inspect_pe_overlay` | `inspect view=overlay` |
| `inspect_pe_unwind_ranges` | `inspect view=unwind` |
| `inspect_vsix_package` | `package` |
| `inspect_yara_matches` | `yara` |
