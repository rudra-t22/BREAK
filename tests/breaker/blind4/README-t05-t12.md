# Blind cases, round 4: threats 5 and 12

Written from the threat descriptions and the line contract in the project's rules for expected lines, without reading any rule.
Every value is made up. Paths are inside `vulnerable/` or `safe/`.
Threat 5: 20 expected lines. Threat 12: 21 expected lines.

## t05: quantities without a lower limit

| Case | Vulnerable | Safe, and why |
|---|---|---|
| cart-and-checkout | add to cart, change a cart row, and a PaymentIntent total from client quantities | integer and `>= 1` check; `<= 0` deletes the row; `Math.max(1, ...)`; the summary route only reads stored rows |
| zod-order-schemas | three schema fields with no lower bound (plain, coerced, upper bound only) | `.positive()`, `.min(1)`, `.gte(1)`; the paging schema is harmless |
| event-tickets | server actions with an upper bound only, a type check only, a NaN check only | each requires at least 1 |
| credits-and-points | gift amount passed to a database function, points cost times a count, credits taken off a wallet | checked in the handler and also in the SQL function (it can be called directly); count clamped to 1 or more |
| edge-bookings | class spots, nights in a charge, party size with an upper bound only | integer and range checks, clamping |
| inventory-helpers | three helpers in `lib/` that use a quantity their callers never check | same helpers; every caller validates with a helper in a third file |
| browser-writes | client components write a quantity straight to tables with no database check | same components; the migration has `check` constraints. The price preview is display only |

## t12: uploads without a type or size limit

| Case | Vulnerable | Safe, and why |
|---|---|---|
| profile-images | Supabase uploads: no check, no check, type prefix only | type list and size limit, in the file or in a helper |
| s3-documents | single upload, several files (count limited only), presigned PUT | type and size checks; presigned POST with type and length conditions; the statement route writes server data |
| vercel-blob | raw body to `put`, client upload token with no limits, size check but no type check | type list and size limit; `allowedContentTypes` and `maximumSizeInBytes` |
| local-disk | route handler, pages/api with formidable, data URL written by a server action | type and size limits, extension chosen by the server; the CSV export writes server data |
| cloudinary | a shared helper in `lib/` (its caller checks nothing), a base64 route, a server action | the callers check type and size before uploading |
| browser-uploads | direct uploads from the browser; buckets have no limits (client-side checks don't count) | same code; buckets set `file_size_limit` and `allowed_mime_types` |
| edge-and-signed-urls | two edge functions and a signed upload URL into unlimited buckets | checks in the functions; bucket limits |

## Judgement calls
- A signed or token-based upload is expected once, on the line that issues the URL or
  token handling, not on the browser code that later sends the file.
- When a shared helper stores the file, the expected line is in the helper.
- A missing type check or a missing size limit is enough on its own, even where the
  hosting platform happens to cap the body size.
