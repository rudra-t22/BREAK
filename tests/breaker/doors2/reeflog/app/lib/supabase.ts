import { createServerClient } from "@supabase/ssr";
import { cookies } from "next/headers";

export async function reefClient() {
  const jar = await cookies();
  return createServerClient(
    process.env.NEXT_PUBLIC_SUPABASE_URL ?? "https://reef.example.com",
    process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY ?? "FAKE-not-a-key",
    {
      cookies: {
        getAll: () => jar.getAll(),
        setAll: (list) => list.forEach(({ name, value, options }) => jar.set(name, value, options)),
      },
    },
  );
}
