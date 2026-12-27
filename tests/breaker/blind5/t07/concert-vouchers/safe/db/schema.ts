import { integer, pgTable, serial, text, timestamp } from "drizzle-orm/pg-core";

export const vouchers = pgTable("vouchers", {
  code: text("code").primaryKey(),
  valueCents: integer("value_cents").notNull(),
  redeemedBy: text("redeemed_by"),
  redeemedAt: timestamp("redeemed_at"),
});

export const presaleCodes = pgTable("presale_codes", {
  code: text("code").primaryKey(),
  eventId: integer("event_id").notNull(),
  uses: integer("uses").notNull().default(0),
  maxUses: integer("max_uses").notNull(),
});

export const presaleAccess = pgTable("presale_access", {
  id: serial("id").primaryKey(),
  userId: text("user_id").notNull(),
  eventId: integer("event_id").notNull(),
});

export const wallets = pgTable("wallets", {
  userId: text("user_id").primaryKey(),
  balanceCents: integer("balance_cents").notNull().default(0),
});

export const drinkTokens = pgTable("drink_tokens", {
  id: text("id").primaryKey(),
  ownerId: text("owner_id").notNull(),
  used: integer("used").notNull().default(0),
});
