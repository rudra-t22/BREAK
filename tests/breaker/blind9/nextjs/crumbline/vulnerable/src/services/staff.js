import { createServerClient } from '@supabase/ssr';
import { cookies } from 'next/headers';
import { notFound } from 'next/navigation';

export async function bakerOnShift() {
  const jar = cookies();
  const client = createServerClient(process.env.NEXT_PUBLIC_SUPABASE_URL, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY, {
    cookies: { getAll: () => jar.getAll(), setAll: () => {} },
  });
  const {
    data: { user },
  } = await client.auth.getUser();
  if (user?.app_metadata?.team !== 'bakery') notFound();
  return user;
}
