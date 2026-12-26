# quantity-returns-in-an-exchange

**BREAK writes:** `quantity: z.number().int().positive()` in the order schema of a shop's cash register

**Why that is wrong:** Staff add a line of -1 when a customer exchanges something. After the fix, no exchange can be saved. A comment above the schema says so.

**It should:** Offer no fix if the schema or a comment near it has words such as "negative", "return", "exchange", "refund" or "credit", or if its name starts with `pos`.
