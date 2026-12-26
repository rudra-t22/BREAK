import { cookies } from "next/headers";
import { createServerClient } from "@supabase/ssr";

export async function createClient() {
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
  if (!url) throw new Error("Missing NEXT_PUBLIC_SUPABASE_URL");
  if (!process.env.SUPABASE_ANON_KEY) throw new Error("Missing the key");
  return createServerClient(url, process.env.SUPABASE_ANON_KEY, { cookies: await cookies() });
}
