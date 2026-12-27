import { and, eq, isNull } from "drizzle-orm";
import { db } from "@/db";
import { accessKeys, members } from "@/db/schema";
import { createClient } from "@/lib/supabase/server";

const BETA_TEAM = "7b0c3c52-3f0e-4d3a-9d43-0f0a4c3c1a10";

export async function POST(req: Request) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response(null, { status: 401 });
  const { key } = await req.json();

  return db.transaction(async (tx) => {
    const rows = await tx.select().from(accessKeys).where(eq(accessKeys.key, key)).for("update");
    const found = rows[0];
    if (!found) return Response.json({ error: "Unknown key" }, { status: 404 });
    if (found.claimedBy !== null) return Response.json({ error: "Key taken" }, { status: 409 });

    await tx.update(accessKeys).set({ claimedBy: user.id }).where(eq(accessKeys.key, key));
    await tx.insert(members).values({ teamId: BETA_TEAM, userId: user.id });

    return Response.json({ ok: true });
  });
}
