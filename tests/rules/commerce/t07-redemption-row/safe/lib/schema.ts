import { pgTable, text, unique } from "drizzle-orm/pg-core";

export const promoClaims = pgTable(
  "promo_claims",
  { promoId: text("promo_id"), userId: text("user_id") },
  (t) => [unique().on(t.promoId, t.userId)],
);
