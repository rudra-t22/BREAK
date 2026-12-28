import { integer, primaryKey, sqliteTable, text } from "drizzle-orm/sqlite-core";

export const users = sqliteTable("users", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  email: text("email").notNull().unique(),
  name: text("name").notNull(),
  isStaff: integer("is_staff", { mode: "boolean" }).notNull().default(false),
});

export const posters = sqliteTable("posters", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  title: text("title").notNull(),
  priceCents: integer("price_cents").notNull(),
});

export const cartItems = sqliteTable(
  "cart_items",
  {
    userId: integer("user_id").notNull().references(() => users.id),
    posterId: integer("poster_id").notNull().references(() => posters.id),
    copies: integer("copies").notNull(),
  },
  (t) => [primaryKey({ columns: [t.userId, t.posterId] })]
);

export const orders = sqliteTable("orders", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  userId: integer("user_id").notNull().references(() => users.id),
  totalCents: integer("total_cents").notNull(),
  status: text("status", { enum: ["open", "paid", "shipped"] }).notNull().default("open"),
});
