CREATE TABLE clients (
  client_id SERIAL PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  full_name TEXT NOT NULL,
  level TEXT NOT NULL DEFAULT 'client',
  reset_code TEXT,
  reset_expires TIMESTAMPTZ,
  reset_tries INT NOT NULL DEFAULT 0
);

CREATE TABLE pets (
  pet_id SERIAL PRIMARY KEY,
  client_id INT NOT NULL REFERENCES clients(client_id) ON DELETE CASCADE,
  pet_name TEXT NOT NULL,
  breed TEXT,
  care_notes TEXT NOT NULL DEFAULT ''
);

CREATE TABLE visits (
  visit_id SERIAL PRIMARY KEY,
  pet_id INT NOT NULL REFERENCES pets(pet_id) ON DELETE CASCADE,
  service TEXT NOT NULL,
  visit_on TIMESTAMPTZ NOT NULL,
  status TEXT NOT NULL DEFAULT 'requested'
);
