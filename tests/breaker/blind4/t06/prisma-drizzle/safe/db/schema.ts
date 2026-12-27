import { integer, pgTable, text, timestamp, uuid } from "drizzle-orm/pg-core";

export const reservations = pgTable("reservations", {
  id: uuid("id").primaryKey().defaultRandom(),
  userId: uuid("user_id").notNull(),
  state: text("state").notNull().default("held"),
  totalCents: integer("total_cents").notNull(),
  paidAt: timestamp("paid_at"),
  checkoutSessionId: text("checkout_session_id"),
});
