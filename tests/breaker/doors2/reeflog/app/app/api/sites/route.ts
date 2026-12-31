import { assertSteward, refusalResponse } from "@/lib/buddy";
import { siteBody } from "@/lib/schemas";
import { reefClient } from "@/lib/supabase";

export async function GET() {
  const db = await reefClient();
  const { data } = await db.from("sites").select("id, name, depth_m").order("name");
  return Response.json(data ?? []);
}

export async function POST(request: Request) {
  try {
    await assertSteward();
  } catch (error) {
    return refusalResponse(error);
  }
  const parsed = siteBody.safeParse(await request.json());
  if (!parsed.success) return Response.json(parsed.error.flatten(), { status: 422 });
  const db = await reefClient();
  const { data } = await db.from("sites").insert(parsed.data).select().single();
  return Response.json(data, { status: 201 });
}
