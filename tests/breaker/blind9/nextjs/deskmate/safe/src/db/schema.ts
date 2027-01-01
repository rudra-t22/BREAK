import { pgTable, serial, text, integer, timestamp } from 'drizzle-orm/pg-core';

export const agents = pgTable('accounts', {
  id: serial('id').primaryKey(),
  email: text('email').notNull().unique(),
  fullName: text('full_name').notNull(),
  passwordHash: text('password_hash').notNull(),
  accessLevel: text('access_level').notNull().default('requester'),
});

export const tickets = pgTable('tickets', {
  id: serial('id').primaryKey(),
  ownerId: integer('owner_id').notNull(),
  subject: text('subject').notNull(),
  body: text('body').notNull(),
  state: text('state').notNull().default('open'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const resetCodes = pgTable('reset_codes', {
  email: text('email').primaryKey(),
  code: text('code').notNull(),
  attempts: integer('attempts').notNull().default(0),
  expiresAt: timestamp('expires_at').notNull(),
});
