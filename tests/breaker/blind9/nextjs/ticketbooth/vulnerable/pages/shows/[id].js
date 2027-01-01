import { useState } from 'react';
import { db } from '../../lib/db';

export async function getServerSideProps({ params }) {
  const show = await db.show.findUnique({ where: { id: params.id } });
  if (!show) return { notFound: true };
  return { props: { show: JSON.parse(JSON.stringify(show)) } };
}

export default function ShowPage({ show }) {
  const [seats, setSeats] = useState(1);

  async function buy() {
    const res = await fetch('/api/checkout', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ showId: show.id, seats, priceCents: show.priceCents }),
    });
    const data = await res.json();
    if (data.url) window.location.href = data.url;
  }

  return (
    <main>
      <h1>{show.title}</h1>
      <input type="number" min="1" max="10" value={seats} onChange={(e) => setSeats(Number(e.target.value))} />
      <button onClick={buy}>Buy</button>
    </main>
  );
}
