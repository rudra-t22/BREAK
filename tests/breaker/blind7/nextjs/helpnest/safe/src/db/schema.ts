import { relations } from "drizzle-orm";
import { pgTable, serial, integer, text, timestamp } from "drizzle-orm/pg-core";

export const tickets = pgTable("tickets", {
  id: serial().primaryKey(),
  customerId: text("customer_id").notNull(),
  subject: text().notNull(),
  priority: text({ enum: ["low", "normal", "urgent"] }).notNull().default("normal"),
  createdAt: timestamp("created_at").notNull().defaultNow(),
});

export const messages = pgTable("messages", {
  id: serial().primaryKey(),
  ticketId: integer("ticket_id").notNull().references(() => tickets.id, { onDelete: "cascade" }),
  authorId: text("author_id").notNull(),
  body: text().notNull(),
  attachmentUrl: text("attachment_url"),
});

export const ticketRelations = relations(tickets, ({ many }) => ({ messages: many(messages) }));
export const messageRelations = relations(messages, ({ one }) => ({
  ticket: one(tickets, { fields: [messages.ticketId], references: [tickets.id] }),
}));
