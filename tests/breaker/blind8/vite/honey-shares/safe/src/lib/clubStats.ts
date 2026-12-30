import { supabase } from './supabase';

export async function loadClubStats() {
  const { data } = await supabase.rpc('club_stats').single<{ orders: number; jars: number }>();
  return data ?? { orders: 0, jars: 0 };
}
