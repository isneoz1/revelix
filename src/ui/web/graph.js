// Placement en couches d'un graphe orienté (cycles retournés, nœuds fictifs, barycentres).
export function layout(nodesIn, edgesIn, root, lr = false) {
  const byId = new Map(nodesIn.map((n) => [n.id, { ...n, w: lr ? n.h : n.w, h: lr ? n.w : n.h, out: [], rank: 0 }])), GX = lr ? 14 : 34, GY = lr ? 90 : 46;
  const seen = new Set(), edges = [];
  for (const [a, b, cls] of edgesIn) { if (!byId.has(a) || !byId.has(b)) continue; const k = a + '>' + b; if (seen.has(k)) continue; seen.add(k); edges.push({ a, b, cls, back: a === b }); }
  const adj = new Map([...byId.keys()].map((k) => [k, []]));
  for (const e of edges) if (e.a !== e.b) adj.get(e.a).push(e);
  // Arêtes de retour : parcours en profondeur itératif
  const st = new Map(), order = [], starts = [root, ...byId.keys()].filter((k) => byId.has(k));
  for (const s of starts) {
    if (st.has(s)) continue;
    const stack = [[s, 0]];
    st.set(s, 1);
    while (stack.length) {
      const top = stack[stack.length - 1], l = adj.get(top[0]);
      if (top[1] >= l.length) { st.set(top[0], 2); order.push(top[0]); stack.pop(); continue; }
      const e = l[top[1]++], v = st.get(e.b);
      if (v === 1) e.back = true; else if (!v) { st.set(e.b, 1); stack.push([e.b, 0]); }
    }
  }
  const dag = edges.filter((e) => e.a !== e.b).map((e) => (e.back ? { from: e.b, to: e.a, src: e } : { from: e.a, to: e.b, src: e }));
  for (const e of dag) byId.get(e.from).out.push(e.to);
  for (const id of order.reverse()) { const n = byId.get(id); for (const t of n.out) { const m = byId.get(t); m.rank = Math.max(m.rank, n.rank + 1); } }
  for (let pass = 0, ch = true; ch && pass < byId.size; pass++) { ch = false; for (const n of byId.values()) for (const t of n.out) { const m = byId.get(t); if (m.rank <= n.rank) { m.rank = n.rank + 1; ch = true; } } }
  const layers = [], put = (n) => { (layers[n.rank] ??= []).push(n); };
  for (const n of byId.values()) put(n);
  for (let i = 0; i < layers.length; i++) layers[i] ??= [];
  // Nœuds fictifs pour les arêtes longues
  let vn = 0;
  for (const e of dag) {
    const a = byId.get(e.from), b = byId.get(e.to);
    e.chain = [a];
    for (let r = a.rank + 1; r < b.rank; r++) { const v = { id: '\u0000' + vn++, w: 8, h: 0, dummy: true, rank: r }; put(v); e.chain.push(v); }
    e.chain.push(b);
    for (let i = 0; i + 1 < e.chain.length; i++) { (e.chain[i].dn ??= []).push(e.chain[i + 1]); (e.chain[i + 1].up ??= []).push(e.chain[i]); }
  }
  for (const l of layers) l.forEach((n, i) => { n.ord = i; });
  const big = byId.size + vn > 3000, bary = (n, k) => { const l = n[k]; return l?.length ? l.reduce((s, m) => s + m.ord, 0) / l.length : n.ord; };
  for (let s = 0; s < (big ? 3 : 10); s++) {
    const down = s % 2 === 0;
    for (const l of down ? layers.slice(1) : layers.slice(0, -1).reverse()) { for (const n of l) n.b = bary(n, down ? 'up' : 'dn'); l.sort((p, q) => p.b - q.b || p.ord - q.ord); l.forEach((n, i) => { n.ord = i; }); }
  }
  // Abscisses : positions voulues, puis écarts minimaux
  for (const l of layers) { let x = 0; for (const n of l) { n.x = x + n.w / 2; x += n.w + GX; } }
  const settle = (l) => {
    const L = l.map((n) => n.want ?? n.x), R = L.slice();
    for (let i = 1; i < l.length; i++) L[i] = Math.max(L[i], L[i - 1] + (l[i - 1].w + l[i].w) / 2 + GX);
    for (let i = l.length - 2; i >= 0; i--) R[i] = Math.min(R[i], R[i + 1] - (l[i + 1].w + l[i].w) / 2 - GX);
    l.forEach((n, i) => { n.x = (L[i] + R[i]) / 2; });
    for (let i = 1; i < l.length; i++) { const min = l[i - 1].x + (l[i - 1].w + l[i].w) / 2 + GX; if (l[i].x < min) l[i].x = min; }
  };
  for (let s = 0; s < (big ? 4 : 14); s++) {
    const down = s % 2 === 0;
    for (const l of down ? layers : layers.slice().reverse()) { for (const n of l) { const k = down ? n.up : n.dn; n.want = k?.length ? k.reduce((t, m) => t + m.x, 0) / k.length : n.x; } settle(l); }
  }
  let y = 10, minX = Infinity, maxX = -Infinity;
  for (const l of layers) { const h = Math.max(0, ...l.map((n) => n.h)); for (const n of l) { n.y = y; n.lh = h; minX = Math.min(minX, n.x - n.w / 2); maxX = Math.max(maxX, n.x + n.w / 2); } y += h + GY; }
  for (const l of layers) for (const n of l) n.x -= minX - 20;
  const f = (v) => v.toFixed(1), P = (x, y2) => (lr ? `${f(y2)} ${f(x)}` : `${f(x)} ${f(y2)}`), curve = (px, py, x, ny) => { const my = (py + ny) / 2; return ` C${P(px, my)} ${P(x, my)} ${P(x, ny)}`; }, outE = [];
  for (const e of dag) {
    const back = e.src.back, ch = back ? e.chain.slice().reverse() : e.chain, a = ch[0], z = ch[ch.length - 1];
    let px = a.x + (back ? a.w * 0.3 : 0), py = back ? a.y : a.y + a.h, d = `M${P(px, py)}`;
    for (let i = 1; i < ch.length; i++) {
      const n = ch[i], ny = back ? n.y + (n.dummy ? n.lh : n.h) : n.y, tx = back && n === z ? n.x + n.w * 0.3 : n.x;
      d += curve(px, py, tx, ny);
      px = tx; py = ny;
      if (n.dummy) { py = back ? n.y : n.y + n.lh; d += ` L${P(px, py)}`; }
    }
    outE.push({ d, cls: e.src.cls, back });
  }
  for (const e of edges) if (e.a === e.b) { const n = byId.get(e.a), r = n.x + n.w / 2, b = n.y + n.h; outE.push({ d: `M${P(r - 14, b)} C${P(r - 14, b + 24)} ${P(r + 26, b + 24)} ${P(r + 26, n.y + n.h / 2)} S${P(r - 14, n.y - 24)} ${P(r - 14, n.y)}`, back: true }); }
  const nodes = [...byId.values()], W = maxX - minX + 70, H = y + 10;
  // Orientation gauche → droite : on échange les axes (x reste le centre horizontal du nœud)
  if (lr) for (const n of nodes) { const cx = n.x, top = n.y, w = n.h, h = n.w; n.x = top + w / 2; n.y = cx - h / 2; n.w = w; n.h = h; }
  return { nodes, edges: outE, w: lr ? H : W, h: lr ? W : H };
}
