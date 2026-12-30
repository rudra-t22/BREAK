"use server";

import { revalidatePath } from "next/cache";
import { viewer } from "@/lib/auth";
import { sql } from "@/lib/db";

export async function castVote(filmId: number) {
  const user = await viewer();
  if (!user) return { message: "Log in to vote" };

  const counted = await sql`
    with vote as (
      insert into audience_votes (film_id, voter_id) values (${filmId}, ${user.id})
      on conflict (film_id, voter_id) do nothing
      returning film_id
    )
    update films set vote_count = vote_count + 1 from vote where films.id = vote.film_id
    returning films.id`;
  if (counted.length === 0) return { message: "You already voted for this film" };
  revalidatePath("/");
  return { message: "Thanks!" };
}
