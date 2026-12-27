# quantity-crypto-order

**BREAK writes:** `quantity: z.number().int().positive()` in the order schema of a trading app

**Why that is wrong:** The form's own default is 0.005 BTC. With `.int()` that order, and every other part of a coin or share, is refused. The fixer looks for kilos and litres, but nothing here says "weight".

**It should:** Offer no fix if the schema has a field such as `symbol`, `ticker` or `side`, or if an input has `inputMode="decimal"`.
