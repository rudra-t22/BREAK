CREATE TABLE sleepers (
  id TEXT PRIMARY KEY,
  nickname TEXT NOT NULL UNIQUE,
  pass_salt TEXT NOT NULL,
  pass_hash TEXT NOT NULL,
  readings_left INTEGER NOT NULL DEFAULT 3
);

CREATE TABLE sessions (
  token TEXT PRIMARY KEY,
  sleeper_id TEXT NOT NULL REFERENCES sleepers(id),
  expires_at INTEGER NOT NULL
);

CREATE TABLE dreams (
  id TEXT PRIMARY KEY,
  sleeper_id TEXT NOT NULL REFERENCES sleepers(id),
  body TEXT NOT NULL,
  reading TEXT,
  shared INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE star_codes (
  code TEXT PRIMARY KEY,
  readings INTEGER NOT NULL CHECK (readings > 0),
  redeemed_by TEXT REFERENCES sleepers(id)
);
