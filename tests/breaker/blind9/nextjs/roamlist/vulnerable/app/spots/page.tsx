import { desc } from 'drizzle-orm';
import { db } from '@/lib/db';
import { spots } from '@/drizzle/schema';
import { upvote } from './actions';

export const dynamic = 'force-dynamic';

export default async function Spots() {
  const list = await db.select().from(spots).orderBy(desc(spots.score)).limit(50);
  return (
    <ol>
      {list.map((spot) => (
        <li key={spot.id}>
          {spot.title}, {spot.city} ({spot.score})
          <form action={upvote}>
            <input type="hidden" name="spotId" value={spot.id} />
            <button>Upvote</button>
          </form>
        </li>
      ))}
    </ol>
  );
}
