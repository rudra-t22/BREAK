'use client';

import { useState } from 'react';
import { useRouter } from 'next/navigation';

export default function PlanForm() {
  const router = useRouter();
  const [city, setCity] = useState('');
  const [wishes, setWishes] = useState('');
  const [busy, setBusy] = useState(false);

  async function plan() {
    setBusy(true);
    const res = await fetch('/api/plan', { method: 'POST', body: JSON.stringify({ city, wishes }) });
    setBusy(false);
    if (res.ok) router.push(`/trips/${(await res.json()).id}`);
  }

  return (
    <section>
      <input value={city} onChange={(e) => setCity(e.target.value)} placeholder="City" />
      <textarea value={wishes} onChange={(e) => setWishes(e.target.value)} placeholder="What do you like?" />
      <button onClick={plan} disabled={busy}>
        Plan it
      </button>
    </section>
  );
}
