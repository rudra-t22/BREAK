const Database = require("better-sqlite3");

const db = new Database("dock.db");
db.pragma("foreign_keys = ON");

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    is_staff INTEGER NOT NULL DEFAULT 0
  );
  CREATE TABLE IF NOT EXISTS boats (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    seats INTEGER NOT NULL,
    hourly_cents INTEGER NOT NULL,
    in_service INTEGER NOT NULL DEFAULT 1
  );
  CREATE TABLE IF NOT EXISTS bookings (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    boat_id INTEGER NOT NULL REFERENCES boats(id),
    day TEXT NOT NULL,
    hours INTEGER NOT NULL,
    vests INTEGER NOT NULL,
    total_cents INTEGER NOT NULL,
    phone TEXT
  );
  CREATE TABLE IF NOT EXISTS trip_notes (
    id INTEGER PRIMARY KEY,
    boat_id INTEGER NOT NULL REFERENCES boats(id),
    author TEXT NOT NULL,
    body TEXT NOT NULL
  );
`);

module.exports = db;
