import Link from 'next/link';
import { db } from '../lib/db';

export async function getServerSideProps() {
  const shows = await db.show.findMany({ orderBy: { startsAt: 'asc' } });
  return { props: { shows: JSON.parse(JSON.stringify(shows)) } };
}

export default function Home({ shows }) {
  return (
    <main>
      <h1>Upcoming shows</h1>
      {shows.map((show) => (
        <p key={show.id}>
          <Link href={`/shows/${show.id}`}>{show.title}</Link> ${(show.priceCents / 100).toFixed(2)}
        </p>
      ))}
    </main>
  );
}
