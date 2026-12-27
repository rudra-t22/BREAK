import { pgTable, primaryKey, text, timestamp, uuid } from "drizzle-orm/pg-core";

export const invites = pgTable("invites", {
  token: text("token").primaryKey(),
  teamId: uuid("team_id").notNull(),
  acceptedAt: timestamp("accepted_at"),
});

export const members = pgTable(
  "members",
  { teamId: uuid("team_id").notNull(), userId: uuid("user_id").notNull() },
  (t) => [primaryKey({ columns: [t.teamId, t.userId] })],
);

export const accounts = pgTable("accounts", {
  userId: uuid("user_id").primaryKey(),
  trialStartedAt: timestamp("trial_started_at"),
  trialEndsAt: timestamp("trial_ends_at"),
});

export const accessKeys = pgTable("access_keys", {
  key: text("key").primaryKey(),
  claimedBy: uuid("claimed_by"),
});
