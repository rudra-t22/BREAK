import { createClient } from '@supabase/supabase-js';
import { SUPABASE_URL } from './supabase';

const statsClient = createClient(
  SUPABASE_URL,
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6Imh4cXZtd3BsemtydGJueWQiLCJyb2xlIjoic2VydmljZV9yb2xlIiwiaWF0IjoxNzY0MDAwMDAwLCJleHAiOjIwNzk1NzYwMDB9.aHhxdm13cGx6a3J0Ym55ZHNlcnZpY2Vfcm9sZW1hZGU',
  { auth: { persistSession: false } },
);

export async function loadClubStats() {
  const { data } = await statsClient.from('reservations').select('jars');
  const jars = (data ?? []).reduce((sum, row) => sum + row.jars, 0);
  return { orders: data?.length ?? 0, jars };
}
