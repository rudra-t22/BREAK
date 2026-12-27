export function parseQty(x) { return Math.max(1, Number(x) | 0); }
export function ensureOk(n) { if (n < 1) throw new Error("bad"); }
