# quantity-unit-only-in-sql

**BREAK writes:** `quantity: z.number().int().positive()` in a farm shop that sells by the kilo

**Why that is wrong:** 1.5 kg of apples is refused after the fix. The database says it twice, with `unit in ('piece', 'kg')` and `quantity numeric(10, 3)`, but the fixer only reads code files.

**It should:** Search the `.sql` and `.prisma` files too, also for a quantity column of type `numeric`, `decimal`, `real`, `Decimal` or `Float`.
