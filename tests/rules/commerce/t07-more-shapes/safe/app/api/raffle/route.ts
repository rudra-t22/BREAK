import { db } from "@/lib/supabase";
import { userId } from "@/lib/session";

export async function POST(req: Request) {
  const { songId } = await req.json();
  const id = await userId();
  const { error } = await db.from("song_votes").insert({ song_id: songId, user_id: id });
  if (error?.code === "23505") return Response.json({ error: "One vote each" }, { status: 409 });
  const { data: song } = await db.from("songs").select("votes").eq("id", songId).single();
  await db.from("songs").update({ votes: song.votes + 1 }).eq("id", songId);
  return Response.json({ ok: true });
}
