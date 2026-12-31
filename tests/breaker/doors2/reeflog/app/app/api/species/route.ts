import { reefClient } from "@/lib/supabase";

export async function GET(request: Request) {
  const term = new URL(request.url).searchParams.get("q") ?? "";
  const db = await reefClient();
  const { data } = await db.from("species").select("*").ilike("common_name", `%${term}%`).limit(50);
  return Response.json(data ?? []);
}
