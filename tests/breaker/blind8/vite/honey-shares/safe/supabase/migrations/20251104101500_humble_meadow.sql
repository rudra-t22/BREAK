/*
  # Honey shares schema

  1. New Tables
    - `hives` - every hive of the club
    - `inspections` - notes written by keepers after opening a hive
    - `harvests` - kilos collected per hive
    - `honey_batches` - jars that members can reserve
    - `reservations` - who reserved how many jars
*/

CREATE TABLE IF NOT EXISTS hives (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL,
  location text NOT NULL,
  keeper_id uuid NOT NULL REFERENCES auth.users(id)
);

CREATE TABLE IF NOT EXISTS inspections (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  hive_id uuid NOT NULL REFERENCES hives(id) ON DELETE CASCADE,
  keeper_id uuid NOT NULL REFERENCES auth.users(id),
  notes text NOT NULL,
  queen_seen boolean DEFAULT false,
  created_at timestamptz DEFAULT now()
);

CREATE TABLE IF NOT EXISTS harvests (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  hive_id uuid NOT NULL REFERENCES hives(id),
  keeper_id uuid NOT NULL REFERENCES auth.users(id),
  kilos numeric NOT NULL CHECK (kilos > 0),
  harvested_on date DEFAULT current_date
);

CREATE TABLE IF NOT EXISTS honey_batches (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  label text NOT NULL,
  description text,
  price_cents integer NOT NULL CHECK (price_cents > 0)
);

CREATE TABLE IF NOT EXISTS reservations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  batch_id uuid NOT NULL REFERENCES honey_batches(id),
  member_id uuid NOT NULL REFERENCES auth.users(id),
  jars integer NOT NULL CHECK (jars BETWEEN 1 AND 24),
  total_cents integer NOT NULL,
  created_at timestamptz DEFAULT now()
);

ALTER TABLE hives ENABLE ROW LEVEL SECURITY;
ALTER TABLE inspections ENABLE ROW LEVEL SECURITY;
ALTER TABLE harvests ENABLE ROW LEVEL SECURITY;
ALTER TABLE honey_batches ENABLE ROW LEVEL SECURITY;
ALTER TABLE reservations ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Members can view hives"
  ON hives FOR SELECT TO authenticated USING (true);

CREATE POLICY "Members can read inspections"
  ON inspections FOR SELECT TO authenticated USING (true);

CREATE POLICY "Keepers can add inspections"
  ON inspections FOR INSERT TO authenticated
  WITH CHECK (auth.uid() = keeper_id);

CREATE POLICY "Keepers can edit inspections"
  ON inspections FOR UPDATE TO authenticated
  USING (auth.uid() = keeper_id)
  WITH CHECK (auth.uid() = keeper_id);

CREATE POLICY "Keepers manage their own harvests"
  ON harvests FOR ALL TO authenticated
  USING (auth.uid() = keeper_id)
  WITH CHECK (auth.uid() = keeper_id);

CREATE POLICY "Anyone can see the honey for sale"
  ON honey_batches FOR SELECT TO anon, authenticated USING (true);

CREATE POLICY "Members see their own reservations"
  ON reservations FOR SELECT TO authenticated
  USING (auth.uid() = member_id);

-- Only two totals leave this function, never the rows themselves
CREATE FUNCTION club_stats()
RETURNS TABLE (orders bigint, jars bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = ''
AS $$
  SELECT count(*), coalesce(sum(r.jars), 0) FROM public.reservations r;
$$;
