# quantity-schema-reads-old-orders

**BREAK writes:** `quantity: z.number().int().positive()` in a schema that checks rows from the database

**Why that is wrong:** A refunded order has quantity 0. After the fix, `parse` throws for the whole list, so a customer with one refunded order can't open their orders any more. Nothing here comes from a request, so there is no bug to fix either.

**It should:** Offer no fix if the schema has fields that only the server sets, such as `created_at` or `createdAt`, or a `status`.
