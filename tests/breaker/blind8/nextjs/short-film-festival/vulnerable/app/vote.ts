"use server";

import { revalidatePath } from "next/cache";
import { viewer } from "@/lib/auth";
import { sql } from "@/lib/db";

export async function castVote(filmId: number) {
  const user = await viewer();
  if (!user) return { message: "Log in to vote" };

  const earlier = await sql`select id from audience_votes where film_id = ${filmId} and voter_id = ${user.id}`;
  if (earlier.length > 0) return { message: "You already voted for this film" };

  await sql`insert into audience_votes (film_id, voter_id) values (${filmId}, ${user.id})`;
  await sql`update films set vote_count = vote_count + 1 where id = ${filmId}`;
  revalidatePath("/");
  return { message: "Thanks!" };
}
