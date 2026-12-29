import { sql } from "@/lib/db";
import { VoteButton } from "./vote-button";

export const dynamic = "force-dynamic";

export default async function Programme() {
  const films = await sql`select id, title, minutes, synopsis, vote_count from films order by title`;
  return (
    <main>
      <h1>Short Film Festival</h1>
      {films.map((film) => (
        <section key={film.id}>
          <h2>{film.title} ({film.minutes} min)</h2>
          <p>{film.synopsis}</p>
          <VoteButton filmId={film.id} votes={film.vote_count} />
        </section>
      ))}
    </main>
  );
}
