# quantity-hours-booked

**BREAK writes:** `quantity: z.number().int().positive()` where people book a freelancer by the hour

**Why that is wrong:** The form offers 0.5 and 1.5 hours. After the fix the server refuses both.

**It should:** Offer no fix if the schema has a `unit` field, because then the quantity can be anything. Other units to know: hours, days, yards, feet, m2, GB, tons.
