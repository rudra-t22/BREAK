import { createClient } from "@libsql/client";

const db = createClient({ url: process.env.DB_URL || "file:contest.db" });

await db.executeMultiple(`
  CREATE TABLE IF NOT EXISTS members (
    id INTEGER PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    pass TEXT NOT NULL,
    nickname TEXT NOT NULL,
    region TEXT DEFAULT '',
    role TEXT NOT NULL DEFAULT 'hiker'
  );
  CREATE TABLE IF NOT EXISTS logins (
    token TEXT PRIMARY KEY,
    member_id INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS invites (
    code TEXT PRIMARY KEY,
    created_by INTEGER NOT NULL,
    used INTEGER NOT NULL DEFAULT 0
  );
  CREATE TABLE IF NOT EXISTS entries (
    id INTEGER PRIMARY KEY,
    member_id INTEGER NOT NULL,
    caption TEXT NOT NULL,
    votes INTEGER NOT NULL DEFAULT 0
  );
  CREATE TABLE IF NOT EXISTS votes (
    entry_id INTEGER NOT NULL,
    member_id INTEGER NOT NULL,
    PRIMARY KEY (entry_id, member_id)
  );
`);
console.log("Database is ready");
