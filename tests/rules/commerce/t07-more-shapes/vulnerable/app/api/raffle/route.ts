import { db } from "@/lib/supabase";
import { userId } from "@/lib/session";

export async function POST(req: Request) {
  const { songId } = await req.json();
  await userId();
  const { data: song } = await db.from("songs").select("votes").eq("id", songId).single();
  await db.from("songs").update({ votes: song.votes + 1 }).eq("id", songId);
  return Response.json({ ok: true });
}
