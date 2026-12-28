import { pgTable, text, varchar, boolean, timestamp } from "drizzle-orm/pg-core";
import { createInsertSchema } from "drizzle-zod";

export const users = pgTable("users", {
  id: varchar("id").primaryKey(),
  username: text("username").notNull().unique(),
  password: text("password").notNull(),
  isAdmin: boolean("is_admin").notNull().default(false),
});

export const documents = pgTable("documents", {
  id: varchar("id").primaryKey(),
  userId: varchar("user_id").notNull(),
  title: text("title").notNull(),
});

export const todos = pgTable("todos", {
  id: varchar("id").primaryKey(),
  text: text("text").notNull(),
  done: boolean("done").default(false),
});

export const insertUserSchema = createInsertSchema(users).pick({
  username: true,
  password: true,
});
export const insertDocumentSchema = createInsertSchema(documents).omit({ id: true, userId: true });
export type User = typeof users.$inferSelect;
export type InsertUser = typeof users.$inferInsert;
