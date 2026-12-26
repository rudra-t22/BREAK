import postgres from 'postgres';

// The local database of `supabase start` has the same password for everybody
export const sql = postgres(process.env.DATABASE_URL ?? 'postgresql://postgres:postgres@127.0.0.1:54322/postgres');
