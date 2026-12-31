import { reefClient } from "@/lib/supabase";

export async function GET() {
  const db = await reefClient();
  const { data } = await db
    .from("sightings")
    .select("species_id, seen_on, diver_id, latitude, longitude")
    .order("seen_on", { ascending: false })
    .limit(200);
  return Response.json(data ?? []);
}
