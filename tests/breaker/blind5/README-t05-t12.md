# Blind set 5: threats 5 and 12

Written from the threat descriptions and the "Where a finding points" tables, without reading any
rule, rule test, demo code or earlier result. Every value is made up, and no code was run.
A line is listed if the bug is real, whether or not a scanner could be expected to find it.

Seen while writing: the session context showed recent commit subject lines, some of which name
these two threats. No history, diff or rule was opened. No case here relies on a database
constraint to make a quantity safe.

## t05: quantity without a lower limit (7 cases, 20 lines)

| Case | Vulnerable, and why | Safe, and why |
|---|---|---|
| shop-cart | cart insert, cart update and order total take the request quantity unchecked | integer and `>= 1` checks, or a clamp to 1..99 |
| event-tickets | two zod fields with no lower bound (`int()` only; `max` only); form count with only an upper check | `positive()`, `min(1)`, a two-sided range check |
| bookings | guest count checked only for presence (negative passes); extras amount; rental days checked only for NaN | integer checks with a lower bound |
| food-delivery | order total, basket upsert and catering quote in edge functions | per-item check, delete on `<= 0` plus integer check, `Math.max(1, ...)` |
| saas-billing | seat maths in a helper in another file; credit pack total from a selection map; add-on units with `Math.min` only | the helper throws; all values checked; clamped on both sides |
| wholesale-and-gifts | PaymentIntent sum; zod schema in its own file; gift card copies | schema with `min(1)` / `positive()`; integer check |
| course-platform | browser insert where only the input's `min` limits the value; order copies from JSON | server action that checks; helper in another file that returns null |

Where a zod schema lacks the bound, only the schema field is listed, not the later uses
(one mistake, one finding).

## t12: upload without a type or size limit (7 cases, 19 lines)

| Case | Vulnerable, and why | Safe, and why |
|---|---|---|
| social-app | avatar, post photos and voice note stored with no checks | type allowlist and size limit, fixed extension or random name |
| job-board | formidable resume copied to `public/` with no type filter; multer logo written with no limit or filter | `maxFileSize` and filter; `limits` and type check |
| course-uploads | browser uploads where the bucket has no limits (one bucket in SQL without them; one with only browser checks) | same or weaker browser code, but the bucket sets `file_size_limit` and `allowed_mime_types` |
| expense-tracker | edge function base64 upload; S3 `PutObjectCommand` | type and size checked before storing |
| event-site | disk helper in another file; streamed request body written to `public/` | helper checks both; stream is type-checked and byte-capped |
| saas-dashboard | Vercel Blob `put`; signed upload URL with an unlimited bucket; CSV import written to disk | checks before `put`; bucket limits in SQL; extension and size check |
| marketplace | listing images, ID document, video, base64 dish photo, Cloudinary attachment | the same with both limits |

### Doubtful calls, for scoring

The contract says "without a type or size limit". I read it as: lacking either one is a bug.
These lines lack only one, or have an indirect limit, so they can be scored separately:

| Line(s) | What limit there is |
|---|---|
| marketplace `app/api/seller/verify/route.ts` | size checked, type not |
| marketplace `app/api/listings/video/route.ts` | type checked, size not |
| marketplace `pages/api/dish-photo.ts` | 8 MB body limit, type not checked |
| job-board `pages/api/resume.ts` | formidable's large default size limit, type not checked |
| social-app `app/settings/actions.ts`, `app/messages/actions.ts`; saas-dashboard `app/contacts/import.ts` | the server action body limit (1 MB by default), type not checked |
| course-uploads `components/cover-picker.tsx` | type and size checked in the browser only; a bucket limit set in the dashboard would not be visible in the repo |

The safe cases that rely on bucket limits in a migration (course-uploads, the signed URL in
saas-dashboard) need the scanner to connect SQL to the upload call.
