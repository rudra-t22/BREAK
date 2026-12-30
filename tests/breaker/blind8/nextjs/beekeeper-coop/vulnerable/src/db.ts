import { drizzle } from "drizzle-orm/node-postgres";
import { integer, pgTable, serial, text, timestamp, uuid } from "drizzle-orm/pg-core";

export const members = pgTable("members", {
  clerkId: text("clerk_id").primaryKey(),
  apiary: text("apiary").notNull(),
  points: integer("points").notNull().default(0),
});

export const harvests = pgTable("harvests", {
  id: serial("id").primaryKey(),
  flower: text("flower").notNull(),
  jarCents: integer("jar_cents").notNull(),
  pressedAt: timestamp("pressed_at").notNull().defaultNow(),
});

export const orders = pgTable("orders", {
  id: uuid("id").primaryKey().defaultRandom(),
  memberId: text("member_id").notNull(),
  harvestId: integer("harvest_id").notNull().references(() => harvests.id),
  jars: integer("jars").notNull(),
  state: text("state", { enum: ["open", "paid"] }).notNull().default("open"),
});

export const claims = pgTable("claims", {
  id: serial("id").primaryKey(),
  memberId: text("member_id").notNull(),
  reward: text("reward").notNull(),
  claimedAt: timestamp("claimed_at").notNull().defaultNow(),
});

export const db = drizzle(process.env.DATABASE_URL!);
