CREATE TABLE trips (
  id serial PRIMARY KEY,
  planner_email text NOT NULL,
  city text NOT NULL,
  plan text NOT NULL DEFAULT '',
  created_at timestamp NOT NULL DEFAULT now()
);

CREATE TABLE spots (
  id serial PRIMARY KEY,
  city text NOT NULL,
  title text NOT NULL,
  score integer NOT NULL DEFAULT 0
);

CREATE TABLE spot_votes (
  id serial PRIMARY KEY,
  spot_id integer NOT NULL REFERENCES spots(id),
  voter_email text NOT NULL,
  UNIQUE (spot_id, voter_email)
);
