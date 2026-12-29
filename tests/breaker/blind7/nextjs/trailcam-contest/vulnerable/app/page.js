import { db } from "~/lib/db";
import VoteButton from "./vote-button";

export const dynamic = "force-dynamic";

export default async function Home() {
  const { rows } = await db.execute(
    "SELECT e.id, e.caption, e.votes, m.nickname FROM entries e JOIN members m ON m.id = e.member_id"
  );
  // different order for every visitor, so nobody is always on top
  const shuffled = rows.map((r) => ({ ...r, k: Math.random() })).sort((a, b) => a.k - b.k);

  return (
    <main>
      <h1>Best trail cam moments</h1>
      {shuffled.map((e) => (
        <section key={e.id}>
          <h2>{e.caption}</h2>
          <p>by {e.nickname}</p>
          <VoteButton id={e.id} votes={e.votes} />
        </section>
      ))}
    </main>
  );
}
