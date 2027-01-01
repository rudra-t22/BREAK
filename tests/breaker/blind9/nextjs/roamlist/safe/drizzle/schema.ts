import { pgTable, serial, text, integer, timestamp, unique } from 'drizzle-orm/pg-core';

export const trips = pgTable('trips', {
  id: serial('id').primaryKey(),
  plannerEmail: text('planner_email').notNull(),
  city: text('city').notNull(),
  plan: text('plan').notNull().default(''),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const spots = pgTable('spots', {
  id: serial('id').primaryKey(),
  city: text('city').notNull(),
  title: text('title').notNull(),
  score: integer('score').notNull().default(0),
});

export const spotVotes = pgTable(
  'spot_votes',
  {
    id: serial('id').primaryKey(),
    spotId: integer('spot_id').notNull(),
    voterEmail: text('voter_email').notNull(),
  },
  (table) => ({ onePerPerson: unique().on(table.spotId, table.voterEmail) }),
);
