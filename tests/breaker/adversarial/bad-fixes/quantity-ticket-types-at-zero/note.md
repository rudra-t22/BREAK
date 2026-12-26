# quantity-ticket-types-at-zero

**BREAK writes:** `quantity: z.number().int().positive()` for the tickets in a checkout schema

**Why that is wrong:** The form sends every ticket type, with 0 for the ones that were not chosen. The server drops those with `quantity > 0`. After the fix, the schema refuses the whole order unless the customer buys every type. `_ZERO` sees `quantity: 0` and `quantity === 0`, but not `quantity: counts[id] ?? 0` or `quantity > 0`.

**It should:** Treat `quantity > 0` and `quantity: ... ?? 0` or `|| 0` as a sign that 0 is used, and offer no fix.
