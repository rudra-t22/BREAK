import { createServerClient } from "@supabase/ssr";
import { createClient } from "@supabase/supabase-js";
import { getCookies, setCookie } from "@tanstack/react-start/server";

export const db = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);

export function sessionClient() {
  return createServerClient(process.env.SUPABASE_URL!, process.env.SUPABASE_PUBLISHABLE_KEY!, {
    cookies: {
      getAll: () => Object.entries(getCookies()).map(([name, value]) => ({ name, value })),
      setAll: (list) => list.forEach((c) => setCookie(c.name, c.value, c.options)),
    },
  });
}

/** Returns the profile of the signed in user, or throws. */
export async function currentProfile() {
  const { data } = await sessionClient().auth.getUser();
  if (!data.user) throw new Error("Please sign in");
  const { data: profile } = await db
    .from("profiles")
    .select("id, name, role, team_id")
    .eq("id", data.user.id)
    .single();
  if (!profile) throw new Error("No profile");
  return profile;
}
