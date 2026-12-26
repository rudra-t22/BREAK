DROP POLICY IF EXISTS "Allow product changes" ON "public"."products";
CREATE POLICY "Allow product changes" ON "public"."products"
  AS PERMISSIVE FOR UPDATE
  TO anon, authenticated
  USING (true)
  WITH CHECK (true);
