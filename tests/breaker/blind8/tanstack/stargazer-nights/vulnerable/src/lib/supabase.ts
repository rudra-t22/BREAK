import { createClient } from "@supabase/supabase-js";

export const supabase = createClient(
  import.meta.env.VITE_SUPABASE_URL as string,
  import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY as string,
);

export async function bearer() {
  const { data } = await supabase.auth.getSession();
  return { authorization: `Bearer ${data.session?.access_token}` };
}
