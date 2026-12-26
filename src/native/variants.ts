// The variant of a processor that reads code of which nothing says more (a raw image): chosen from its instructions.
import { riscvRaw } from './riscvvariant.ts';
import { sparcRaw } from './sparcvariant.ts';

/** A language, and what is worth saying about the choice. */
export interface VariantChoice { lang: string; notes: string[] }

/** The variant that reads a raw image, whose only witness is its code; null: the language given or found, the usual one, stays. */
export function rawVariant(id: string, parts: Uint8Array[]): VariantChoice | null {
  return /^RISCV:/.test(id) ? riscvRaw(id, parts) : id === 'sparc:BE:32:default' ? sparcRaw(parts) : null;
}
