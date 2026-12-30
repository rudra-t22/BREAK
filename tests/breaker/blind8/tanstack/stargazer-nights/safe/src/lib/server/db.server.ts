import { createClient } from "@supabase/supabase-js";

export const db = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SECRET_KEY!, {
  auth: { persistSession: false },
});

export async function isStaff(userId: string) {
  const { data } = await db.from("staff").select("user_id").eq("user_id", userId).maybeSingle();
  return data !== null;
}

export async function userFromRequest(request: Request) {
  const token = request.headers.get("authorization")?.replace(/^Bearer /, "");
  if (!token) return null;
  const { data } = await db.auth.getUser(token);
  return data.user;
}
