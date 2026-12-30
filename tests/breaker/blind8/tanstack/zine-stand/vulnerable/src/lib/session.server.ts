import { createClient } from "@supabase/supabase-js";
import { getRequestHeader } from "@tanstack/react-start/server";

export const adminDb = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);

export async function getMember() {
  const jwt = getRequestHeader("authorization")?.replace("Bearer ", "") ?? "";
  const { data: auth } = await adminDb.auth.getUser(jwt);
  if (!auth.user) throw new Error("Not signed in");
  const { data: member } = await adminDb.from("members").select("id, role").eq("id", auth.user.id).maybeSingle();
  return { userId: auth.user.id, role: (member?.role ?? "none") as string };
}
