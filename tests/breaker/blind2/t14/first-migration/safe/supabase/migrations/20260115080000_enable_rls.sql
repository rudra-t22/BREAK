ALTER TABLE orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."invoices"
  ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Users can read their own orders" ON orders
  FOR SELECT TO authenticated
  USING ((SELECT auth.uid()) = user_id);
