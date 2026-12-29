import { boolean, integer, pgTable, serial, text, timestamp } from "drizzle-orm/pg-core";

export const users = pgTable("users", {
  id: serial("id").primaryKey(),
  email: text("email").notNull().unique(),
  passwordHash: text("password_hash").notNull(),
  displayName: text("display_name").notNull(),
  city: text("city"),
  bio: text("bio"),
  role: text("role", { enum: ["grower", "moderator"] }).notNull().default("grower"),
  sprouts: integer("sprouts").notNull().default(0),
  welcomeGiftTaken: boolean("welcome_gift_taken").notNull().default(false),
});

export const cuttings = pgTable("cuttings", {
  id: serial("id").primaryKey(),
  ownerId: integer("owner_id").notNull().references(() => users.id),
  species: text("species").notNull(),
  notes: text("notes"),
  photoPath: text("photo_path"),
  hidden: boolean("hidden").notNull().default(false),
  createdAt: timestamp("created_at").notNull().defaultNow(),
});
