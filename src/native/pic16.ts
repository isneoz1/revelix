/**
 * PIC16: GOTO and CALL carry only the low 11 bits of their target; the others come from PCLATH, which the instructions
 * before set bit by bit. Bits nobody set are those of the current page.
 */
export class Page {
  #known = 0; #value = 0; #w = -1;
  reset(): void { this.#known = 0; this.#w = -1; }
  /** Follows the instruction “w” at the byte address “at”; gives the byte address a GOTO or a CALL goes to, or -1. */
  step(at: number, w: number): number {
    w &= 0x3fff; const lit = this.#w; this.#w = -1;
    if ((w & 0x3000) === 0x2000) { const page = ((at >> 1) >> 8) & 0x78; return ((((this.#value & this.#known) | (page & ~this.#known)) & 0x78) * 256 + (w & 0x7ff)) * 2; }
    if ((w & 0x3800) === 0x1000 && (w & 0x7f) === 0x0a) { const b = 1 << ((w >> 7) & 7); this.#known |= b; if (w & 0x400) this.#value |= b; else this.#value &= ~b; }
    else if ((w & 0x3f80) === 0x3180) { this.#known = 0x7f; this.#value = w & 0x7f; }
    else if ((w & 0x3f00) === 0x3000) this.#w = w & 0xff;
    else if (w === 0x018a) { this.#known = 0x7f; this.#value = 0; }
    else if (w === 0x008a) { this.#known = lit >= 0 ? 0x7f : 0; this.#value = lit & 0x7f; }
    return -1;
  }
}
