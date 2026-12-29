# Blind cases: threats 6 and 7

Written from the threat descriptions and the line tables in the project's rules for expected lines, without reading any rule.
A line is "vulnerable" if the bug is real, whether or not a scanner could be expected to
find it. Paths are inside `vulnerable/` or `safe/`. Every value is made up.

Each threat has 20 expected lines. Safe repos hold a look-alike for each of them.

## t06: faked payments

| Case | Vulnerable (why) | Safe (why) |
|---|---|---|
| bakery-webhooks | Stripe webhook that only reads JSON; one that verifies only when secret and header are present; one that parses the body anyway when verification fails | verification in a helper file; missing header rejected; failure returns 400. All check the payment or subscription state |
| other-providers | `pages/api` webhooks: Razorpay with no check; Lemon Squeezy that only checks the header exists; Paystack that computes the HMAC and only logs a mismatch | HMAC compared and rejected, in the handler or in a helper file |
| edge-functions | Supabase edge functions (`Deno.serve`, `serve`) that trust the posted event | `constructEventAsync`; the other takes only the event id and fetches the event from Stripe |
| ticket-success-pages | success page marking paid from `order_id`; session retrieved but `payment_status` never read; route that only checks a `session_id` is present; `getServerSideProps` trusting `redirect_status` | page that only reads the status; session or PaymentIntent fetched and its status, owner and order checked |
| court-booking-client | browser code writes `paid` (an RLS policy lets the owner update); route trusting a `pi_` string; server action that retrieves the intent but never checks status or booking | browser calls a server action, no update policy; route and action check status and booking id |
| saas-plans | server action, API route and billing page (`?success=true`) that switch the plan on | Stripe checkout; plan set only for the user's own active subscription |
| food-delivery | order created as `PAID` because the client sent a `paymentIntentId`; a mock `processPayment` that always succeeds | order created `PENDING`; a real confirmed PaymentIntent. An admin marking a cash order paid (in both repos) is fine |

## t07: unlimited redemptions

| Case | Vulnerable (why) | Safe (why) |
|---|---|---|
| candle-shop-credit | check then insert with no unique constraint; gift card flag read then set with no filter; welcome bonus the same | unique constraint with insert first; updates filtered on the unused state, result checked |
| writing-saas-codes | Prisma: promo use checked then created (no `@@unique`); invite checked then marked; seat limit counted then grant created | `@@unique`; `updateMany` with a condition and `count` checked |
| game-rewards | daily reward, achievement and chest: state read, then written without a condition | the write carries the condition and nothing is granted if no row changed |
| mealkit-referrals | `referred_by` checked then set; referral bonus status checked then set | `.is("referred_by", null)` and `.eq("status", "earned")` on the update |
| concert-vouchers | Drizzle: voucher checked then updated inside a transaction (still races); use counter written from an old read; drink token marked used by a helper in another file | `isNull` / `lt` / `used = 0` in the `where`, `returning` checked |
| course-sql-functions | plpgsql functions: check then insert with no unique constraint; flag read without `for update` | unique plus `on conflict do nothing` and `not found`; `select ... for update` |
| newsletter-edge | check then insert, and check then `upsert`, with no unique constraint | unique constraint: error `23505` handled; `upsert` with `ignoreDuplicates` and the returned rows checked |
| yoga-studio-promos | free-trial flag and promo use counter: read, then written without a condition | filtered update; counter updated only if still equal to the value read |

## Judgement calls
- Use limits (`maxUses`, `usage_limit`) count as threat 7: the race lets a code be redeemed
  more often than allowed.
- `ticket-success-pages` and `saas-plans`: a session or subscription that is retrieved but
  belongs to the user is not enough unless its state is checked.
- `court-booking-client`: only the browser write is expected, not the RLS policy that allows
  it (the policy is limited to the owner's rows, so threat 14 does not apply).
