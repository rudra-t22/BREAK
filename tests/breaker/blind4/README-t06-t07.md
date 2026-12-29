# Blind cases, round 4: threats 6 and 7

Written from the threat descriptions and the "Where a finding points" tables in the project's rules for expected lines,
without reading any rule. Every value is made up. A line is vulnerable if the bug is real,
whether or not a scanner could be expected to find it. Each repo has a `.gitignore` that
covers env files.

## t06: faked payments (23 vulnerable lines)

| Case | Vulnerable, and why | Safe, and why |
|---|---|---|
| stripe-webhooks | App Router, pages/api and edge function webhooks that parse the body unsigned; a webhook that skips the check when the signature header is absent | `constructEvent` (same file, helper in another file, async in Deno); event fetched again from Stripe by id |
| success-pages | order marked paid on page load; session fetched but payment state never checked; `redirect_status` query trusted; `success=1` grants credits | page only reads; session or PaymentIntent state and owner checked; credits granted once per session |
| actions-and-client | server actions that mark paid or upgrade on request; browser code writes `paid` after `confirmPayment` | server asks PayPal or Stripe first; client only reads; admin records a bank transfer behind a role check |
| paypal | capture result ignored; status sent by the browser trusted; unsigned webhook | status, reference and amount checked with PayPal; webhook verified by PayPal's API |
| other-providers | Lemon Squeezy webhook unsigned; Paddle header only tested for presence; Razorpay signature compared only for a log | HMAC with `timingSafeEqual`; Paddle `unmarshal`; mismatch is rejected |
| prisma-drizzle | plan set from a session id nobody checks; reservation marked paid on request; helper in `lib/` marks an order paid for a route with no proof | Stripe session checked; the same helper is called only from a verified webhook |
| edge-and-api | edge function ignores the PaymentIntent status; PATCH stores `paymentStatus` from the body; handler whose helper in another file only checks the header exists | status and reference checked; status not writable; zero-total order; helper verifies the signature |

## t07: unlimited redemptions (21 vulnerable lines)

| Case | Vulnerable, and why | Safe, and why |
|---|---|---|
| coupons | check then insert with no unique key; read-then-write use counter; check then unconditional update | unique key and insert first; SQL function with a conditional update; update filtered on `used = false` |
| gift-cards-prisma | find then update; interactive transaction without a row lock; count then create with no unique key | `updateMany` filtered on `redeemedAt: null` with count test; `FOR UPDATE`; `@@unique` in a transaction |
| referrals-welcome | referral applied after a separate check; welcome bonus checked then written; edge function with no check | update filtered on `is null` or `false`; unique `member_id` |
| invites-trials-drizzle | invite, trial and access key checked, then updated without a condition | conditional update with `returning`; `.for("update")` in a transaction |
| daily-rewards | time or date checked, then written (one through a helper); check-in insert with no unique key | conditional update; unique `(user_id, claim_date)` |
| sql-functions | plpgsql functions: select then update without a lock; insert with no check; `if exists` then insert | `for update`; unique key; `on conflict do nothing` |
| client-memory-checkout | browser inserts a claim under row-level security with no unique key; single-use code marked unconditionally at checkout; in-memory `Set` as the only guard | unique keys; conditional update |

Where a redemption takes two writes, the expected line is the one that records that the
code or reward was used, not the one that adds the balance.
