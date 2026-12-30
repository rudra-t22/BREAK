import { createClient } from '@supabase/supabase-js';

export const SUPABASE_URL = 'https://hxqvmwplzkrtbnyd.supabase.co';
const SUPABASE_ANON_KEY =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6Imh4cXZtd3BsemtydGJueWQiLCJyb2xlIjoiYW5vbiIsImlhdCI6MTc2NDAwMDAwMCwiZXhwIjoyMDc5NTc2MDAwfQ.aHhxdm13cGx6a3J0Ym55ZGFub25tYWRldXBzaWduYXQ';

export const supabase = createClient(SUPABASE_URL, SUPABASE_ANON_KEY);

export interface Inspection {
  id: string;
  hive_id: string;
  notes: string;
  queen_seen: boolean;
  created_at: string;
}

export interface Batch {
  id: string;
  label: string;
  description: string | null;
  price_cents: number;
}
