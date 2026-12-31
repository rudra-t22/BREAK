import { boolean, integer, pgTable, serial, text, timestamp } from "drizzle-orm/pg-core";

export const farms = pgTable("farms", {
  id: serial("id").primaryKey(),
  name: text("name").notNull(),
});

export const members = pgTable("farm_members", {
  id: serial("id").primaryKey(),
  farmId: integer("farm_id").notNull(),
  userId: text("user_id").notNull(),
  role: text("role").notNull().default("picker"),
});

export const products = pgTable("products", {
  id: serial("id").primaryKey(),
  farmId: integer("farm_id").notNull(),
  name: text("name").notNull(),
  priceCents: integer("price_cents").notNull(),
  stock: integer("stock").notNull().default(0),
  listed: boolean("listed").notNull().default(true),
});

export const orders = pgTable("orders", {
  id: serial("id").primaryKey(),
  buyerId: text("buyer_id").notNull(),
  productId: integer("product_id").notNull(),
  quantity: integer("quantity").notNull(),
  totalCents: integer("total_cents").notNull(),
  status: text("status").notNull().default("placed"),
  createdAt: timestamp("created_at").notNull().defaultNow(),
});

export const payouts = pgTable("payouts", {
  id: serial("id").primaryKey(),
  farmId: integer("farm_id").notNull(),
  amountCents: integer("amount_cents").notNull(),
  sentAt: timestamp("sent_at"),
});
