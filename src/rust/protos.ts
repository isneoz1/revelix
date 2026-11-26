// Nombre d'arguments (en registres) des fonctions de panique de la bibliothèque standard de Rust.
// Elles ne reviennent jamais : sans cela le décompilateur perd souvent leurs derniers arguments,
// dont la position fichier:ligne:colonne.
const P: [RegExp, number][] = [
  [/^core::panicking::panic_fmt\b/, 2], [/^core::panicking::panic_nounwind_fmt/, 3], [/^core::panicking::panic_bounds_check/, 3], [/^core::panicking::panic_misaligned_pointer_dereference/, 3],
  [/^core::panicking::panic_null_pointer_dereference/, 1], [/^core::panicking::panic_(?:str_2015|explicit|display|str)\b/, 3], [/^core::panicking::panic_nounwind(?:_nobacktrace)?$/, 2], [/^core::panicking::panic_cannot_unwind|^core::panicking::panic_in_cleanup/, 0],
  [/^core::panicking::(?:unreachable_display)/, 3], [/^core::panicking::panic$/, 3], [/^core::panicking::panic_const::/, 1], [/^core::panicking::assert_failed_inner/, 7], [/^core::panicking::assert_failed(?:_inner)?\b/, 5], [/^core::panicking::assert_matches_failed/, 5],
  [/^core::option::unwrap_failed/, 1], [/^core::option::expect_failed/, 3], [/^core::result::unwrap_failed/, 5],
  [/^core::str::slice_error_fail(?:_rt)?/, 5], [/^core::slice::index::slice_(?:start_index_len|end_index_len|index_order)_fail/, 3], [/^core::slice::index::slice_(?:start|end)_index_overflow_fail/, 1], [/^core::slice::index::slice_index_fail/, 4],
  [/^core::slice::copy_from_slice_impl::len_mismatch_fail|^core::slice::<impl \[T\]>::copy_from_slice::len_mismatch_fail/, 3], [/^core::cell::panic_already_(?:mutably_)?borrowed/, 1], [/^core::cell::panic_/, 1],
  [/^core::slice::sort::shared::smallsort::panic_on_ord_violation/, 0], [/^alloc::alloc::handle_alloc_error/, 2], [/^alloc::raw_vec::capacity_overflow/, 1], [/^alloc::raw_vec::handle_error/, 3], [/^alloc::vec::Vec<.*>::(?:swap_remove|insert|remove|split_off)::assert_failed/, 3],
  [/^std::process::abort/, 0], [/^std::rt::begin_panic\b/, 3], [/^std::panicking::begin_panic\b/, 3], [/^core::char::convert::from_u32_unchecked/, 1], [/^core::num::flt2dec::/, -1], [/^core::unicode::/, -1],
];
/** Nombre d'arguments connu d'une fonction sans retour, d'après son nom lisible. */
export function panicArity(name: string): number | undefined {
  const n = name.replace(/::h[0-9a-f]{16}$/, '').replace(/^<(.*)>$/, '$1');
  for (const [re, k] of P) if (re.test(n)) return k >= 0 ? k : undefined;
  return undefined;
}
