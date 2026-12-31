import { sitePatch } from "@/lib/schemas";
import { reefClient } from "@/lib/supabase";

type Ctx = { params: Promise<{ siteId: string }> };

export async function GET(_request: Request, { params }: Ctx) {
  const { siteId } = await params;
  const db = await reefClient();
  const { data } = await db.from("sites").select("*").eq("id", siteId).maybeSingle();
  if (!data) return Response.json({ error: "uncharted" }, { status: 404 });
  return Response.json(data);
}

export async function PATCH(request: Request, { params }: Ctx) {
  const { siteId } = await params;
  const parsed = sitePatch.safeParse(await request.json());
  if (!parsed.success) return Response.json(parsed.error.flatten(), { status: 422 });
  const db = await reefClient();
  const { data } = await db.from("sites").update(parsed.data).eq("id", siteId).select().single();
  return Response.json(data);
}
