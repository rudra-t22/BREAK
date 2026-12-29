# Blind cases for threats 1, 2, 4, 5, 6, 7, 8, 10, 11 and 12

Written from the threat descriptions and the project's rules for expected lines alone, without seeing the rules. They measure
precision and recall: `python tests/core/score.py tests/breaker/blind3`.
A line is "vulnerable" if the bug is real, whether or not a scanner could be expected to
find it. The expected line follows the tables in the project's rules for expected lines. Every rule runs on every case,
so each file is meant to be clean for the other threats. The one line that breaks two rules
is listed twice (t10/vercel-ai-sdk). Vulnerable repos also contain harmless code.

| Threat | Vulnerable lines | Safe look-alikes |
|---|---|---|
| t01 | 15 | 21 |
| t02 | 14 | 15 |
| t04 | 13 | 15 |
| t05 | 12 | 16 |
| t06 | 12 | 13 |
| t07 | 12 | 14 |
| t08 | 13 | 13 |
| t10 | 13 | 14 |
| t11 | 13 (one is in t10) | 15 |
| t12 | 12 | 14 |

## t01: admin pages, routes and actions without an admin check
| Case | Vulnerable | Safe |
|---|---|---|
| supabase-admin-panel | page and stats route with no check; page and export that only check the login, not the role | role checked in the page, by a helper (`ensureStaff`), in `app_metadata` and by the `is_admin` database function; admin login page and a blog post about admin dashboards |
| server-actions | three actions: a layout check doesn't protect server actions, which can be called directly | role check, wrapper (`adminAction`), list of owner emails; a page protected by its layout; an admin who changes a role |
| middleware-matchers | the matcher covers `/admin` but not `/api/admin` or `/backoffice` | the matcher covers them; a cron route with a secret |
| pages-router-admin | page and API route with no check | `withAdmin` wrapper, check in `getServerSideProps`, secret token header |
| clerk-and-client-gate | the role is checked in the browser, after the data was sent; route that only checks the login | role check in Clerk's `proxy.ts`; `has({ role })` |

## t02: objects fetched by an id from the request, without an owner check
| Case | Vulnerable | Safe |
|---|---|---|
| prisma-invoices | page, GET, PATCH and DELETE check the login but not the owner | owner in the query, compared after loading, or checked by `loadMyInvoice` |
| supabase-documents | the service role client bypasses row-level security (RLS): read, rename, delete, messages | `.eq("user_id")`, `.match(...)`, user client with an RLS owner policy, public article |
| teams-and-accounts | members of any project; addresses of a `userId` in the URL; any order by number | membership check, `members: { some }`, id from the session, public product, admin route |
| bookings | cancel, guest details, and a public confirmation page with contact data | `assertCanEdit` helper; host checked in the query |

## t04: price from the request
| Case | Vulnerable | Safe |
|---|---|---|
| stripe-checkout | item price, amount, form price, and a total that zod validates but the client still chooses | prices from the database or a plan table, Stripe price id, donation (the giver chooses the amount) |
| orders-in-the-database | order total (Prisma, Supabase); price per night | server total that is only compared with the client's; own expenses; a seller's own listing price |
| subscriptions-and-discounts | plan price, discount, `?amount=`, subtotal and shipping | price ids (from a list or from the client), discount and shipping looked up on the server |
| marketplace | client price with a server fallback; checked pack but unchecked cost | server price, price filter, auction bid above the highest bid |

A price id from the client is safe here: Stripe charges the price stored under that id.

## t05: quantity without a lower limit
| Case | Vulnerable | Safe |
|---|---|---|
| prisma-cart | `!quantity` lets negatives through; only an upper limit; zod `.int()` alone | range check, `Math.max`, `.positive()`, `.min(1)`, a shared quantity schema |
| supabase-orders | form number (the input's `min` only works in the browser); `.max(10)` alone; order total | clamp helper, `.gte(1)`, `!(quantity > 0)` |
| totals-and-credits | cart total, credits (a negative number adds credits), seats checked only with `isNaN` | lodash `clamp`, list of allowed values, `<= 0` check, page number |
| other-validators | valibot and yup without a minimum; negative extra days lower the amount due | `minValue(1)`, `.min(1)`, constant increment |

## t06: faked payments
| Case | Vulnerable | Safe |
|---|---|---|
| stripe-webhooks | parsed body without a check (App and Pages Router); header that is present but never verified | `constructEvent`, also with a raw body stream; `readStripeEvent` helper |
| other-payment-providers | Lemon Squeezy, PayPal and Shopify without a check | HMAC, PayPal's verify API, svix |
| success-pages | order marked as paid because the page was opened; session fetched but `payment_status` ignored; `?success=true` | page that only shows the status; `payment_status` checked; admin records a bank transfer |
| client-confirms-payment | the browser says that it paid: route, action, status in the body | status fetched from Stripe; free order; event fetched again from Stripe by its id |

## t07: codes that can be redeemed more than once
Six of the 12 lines check first and store later, so two requests at the same time both pass:
the gift card (redeem, pay), `applyCoupon`, `applyWelcomeCode`, beta access and `claimGift`.

| Case | Vulnerable | Safe |
|---|---|---|
| prisma-coupons | no check; count checked, then updated; earlier use checked, then stored | unique constraint, conditional `updateMany`, check without redeeming, Stripe promotion codes |
| supabase-gift-cards | used flag and balance checked, then updated; voucher whose use is never stored | `.is("redeemed_at", null)`, database function, primary key on voucher and user |
| invites-and-referrals | use stored but never checked; transaction with the default isolation; referral bonus every time | conditional update, serializable transaction, Redis `nx` |
| promo-credits | no record; record only in a cookie; count checked, then stored | code deleted on use, `FOR UPDATE` lock, conditional balance update |

BREAK doesn't load `schema.prisma`, so `prisma-coupons/safe` also shows the unique
constraint in the code, by handling error P2002.

## t08: self-assigned admin
| Case | Vulnerable | Safe |
|---|---|---|
| prisma-signup | body spread, role enum with `ADMIN`, body as `data`, all form fields | picked fields, buyer or seller role, zod object (drops unknown keys), list of editable fields |
| supabase-profiles | body in `update` and `upsert`; role in `app_metadata` and in the users table | picked fields, role from a stored invite, admin changes a role, chat message with `role: "user"` |
| pages-router-and-teams | body spread, zod `.passthrough()`, `isAdmin`, team role from the URL | lodash `pick`, `.omit().strict()`, constant role, parsed body in a post |
| clerk-onboarding | role in `publicMetadata` | role limited to student, teacher or parent |

## t10: prompt injection
| Case | Vulnerable | Safe |
|---|---|---|
| openai-assistants | persona and job text in the instructions; model output run as SQL | persona looked up in a table, text in the input, structured output used as a filter |
| vercel-ai-sdk | product name and audience in the system prompt; model output as HTML (also t11) | tone from an enum, text in the user message, DOMPurify, `react-markdown` |
| anthropic-and-gemini | student profile and style in the system prompt; output run as SQL and as JavaScript | fixed prompt, language and report from a list, code run in a remote sandbox |
| agents-and-tools | output run as a shell command and as SQL; extra rules added to the instructions | output picks a preset, is limited by a schema, or is only parsed as JSON |

## t11: XSS through other sinks
| Case | Vulnerable | Safe |
|---|---|---|
| links-and-redirects | `javascript:` in a link (React 18 allows it, so this app uses the Pages Router) and in a redirect after login | protocol and origin checks, encoded path |
| ui-libraries | SweetAlert `html`, D3 `.html()`, Mapbox `setHTML`, jQuery `append` | `text`, `.text()`, `setDOMContent`, constant HTML |
| server-responses | SVG and HTML responses with user text | `he`, a small encoder, plain text |
| rich-text | `rehype-raw`, `markdown-it` with `html: true`, `createContextualFragment`, colour in a `<style>` tag (`</style>` ends it) | `rehype-sanitize`, `xss`, DOMPurify fragment, KaTeX, colour checked with a pattern |

## t12: uploads without a type or size limit
| Case | Vulnerable | Safe |
|---|---|---|
| supabase-storage | no check; checks only in the browser; several files | type and size checks, re-encoded with `sharp`, zod file schema, file made by the server |
| local-disk | files in `public/`: no check, only a size check, formidable and multer without limits | content check helper, formidable and multer with limits, generated sitemap |
| blob-and-s3 | Vercel Blob (twice) and S3 | upload token, signed form and UploadThing with limits; generated image |
| bucket-settings | bucket without limits: upload from the browser and from an action | limits set on the bucket in the migration; small CSV that is read but not stored |

## Left out because they are debatable
- t01: admin pages that only run in the browser and get their data from a protected API.
- t01 and t02: unprotected admin routes that also take an id (one bug or two?).
- t05: a quantity passed only to Stripe Checkout, which rejects values below 1.
- t06: unverified webhooks that mark the order as paid in the same file. The table in
  the project's rules for expected lines could mean one finding or two.
- t08: role in `user_metadata`; body spread into something that isn't a user; removing
  `role` from the body before the spread.
- t10: a whole `messages` list from the browser; the user's own saved instructions;
  generated SQL on a read-only connection.
- t12: only a type check, without a size check; signed upload links without limits.
