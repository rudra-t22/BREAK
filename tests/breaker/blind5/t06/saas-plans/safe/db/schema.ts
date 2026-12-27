import { pgTable, text, timestamp } from "drizzle-orm/pg-core";

export const accounts = pgTable("accounts", {
  id: text("id").primaryKey(),
  plan: text("plan").notNull().default("free"),
  upgradedAt: timestamp("upgraded_at"),
});
