CREATE TABLE drivers (
  id            SERIAL PRIMARY KEY,
  email         TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  wallet_cents  INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE sessions (
  token      TEXT PRIMARY KEY,
  driver_id  INTEGER NOT NULL REFERENCES drivers(id),
  expires_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE reset_codes (
  driver_id  INTEGER PRIMARY KEY REFERENCES drivers(id),
  code_hash  TEXT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE driveways (
  id           SERIAL PRIMARY KEY,
  owner_id     INTEGER NOT NULL REFERENCES drivers(id),
  street       TEXT NOT NULL,
  hourly_cents INTEGER NOT NULL CHECK (hourly_cents > 0),
  gate_note    TEXT NOT NULL DEFAULT ''
);

CREATE TABLE stays (
  id          SERIAL PRIMARY KEY,
  driveway_id INTEGER NOT NULL REFERENCES driveways(id),
  driver_id   INTEGER NOT NULL REFERENCES drivers(id),
  plate       TEXT NOT NULL,
  hours       INTEGER NOT NULL,
  starts_at   TIMESTAMPTZ NOT NULL
);

CREATE TABLE vouchers (
  code        TEXT PRIMARY KEY,
  value_cents INTEGER NOT NULL CHECK (value_cents > 0),
  used_by     INTEGER REFERENCES drivers(id)
);
