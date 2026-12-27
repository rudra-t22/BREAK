import { integer, pgTable, serial, text } from "drizzle-orm/pg-core";

export const events = pgTable("events", {
  id: serial("id").primaryKey(),
  priceCents: integer("price_cents").notNull(),
});

export const bookings = pgTable("bookings", {
  id: serial("id").primaryKey(),
  userId: text("user_id").notNull(),
  eventId: integer("event_id").notNull(),
  totalCents: integer("total_cents"),
  seats: integer("seats"),
});

export const orders = pgTable("merch_orders", {
  id: serial("id").primaryKey(),
  userId: text("user_id").notNull(),
  eventId: integer("event_id").notNull(),
  shirts: integer("shirts").notNull(),
});
