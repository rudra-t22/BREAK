/*
  # Pottery shop schema

  1. New Tables
    - `products`, `orders`, `commission_requests`
  2. Security
    - Enable RLS on all tables
*/

CREATE TABLE IF NOT EXISTS products (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL,
  description text DEFAULT '',
  price numeric(10,2) NOT NULL CHECK (price > 0),
  image_url text,
  in_stock boolean DEFAULT true
);

CREATE TABLE IF NOT EXISTS orders (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES auth.users(id),
  items jsonb NOT NULL,
  status text NOT NULL DEFAULT 'pending',
  shipping_note text,
  created_at timestamptz DEFAULT now()
);

CREATE TABLE IF NOT EXISTS commission_requests (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL,
  email text NOT NULL,
  phone text,
  idea text NOT NULL,
  created_at timestamptz DEFAULT now()
);

ALTER TABLE products ENABLE ROW LEVEL SECURITY;
ALTER TABLE orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE commission_requests ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Products are visible to everyone"
  ON products FOR SELECT
  TO anon, authenticated
  USING (true);

CREATE POLICY "Customers see their orders"
  ON orders FOR SELECT
  TO authenticated
  USING (auth.uid() = user_id);

CREATE POLICY "Customers can edit shipping note"
  ON orders FOR UPDATE
  TO authenticated
  USING (auth.uid() = user_id)
  WITH CHECK (auth.uid() = user_id);

-- customers may only touch the note, never the status or the items
REVOKE UPDATE ON orders FROM anon, authenticated;
GRANT UPDATE (shipping_note) ON orders TO authenticated;

CREATE POLICY "Anyone can send a commission request"
  ON commission_requests FOR INSERT
  TO anon, authenticated
  WITH CHECK (true);

-- Requests are read by the studio in the Supabase dashboard, so there is no SELECT policy.
