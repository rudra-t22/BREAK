'use client';

import { useState } from 'react';

type Bread = { id: string; name: string; price: number };

export default function PreorderForm({ breads }: { breads: Bread[] }) {
  const [counts, setCounts] = useState<Record<string, number>>({});
  const [day, setDay] = useState('saturday');

  const total = breads.reduce((sum, b) => sum + b.price * (counts[b.id] ?? 0), 0);

  async function submit() {
    const lines = Object.entries(counts)
      .filter(([, count]) => count > 0)
      .map(([breadId, count]) => ({ breadId, count }));
    const res = await fetch('/api/orders', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ lines, day, total }),
    });
    const { url } = await res.json();
    if (url) window.location.href = url;
  }

  return (
    <div>
      {breads.map((b) => (
        <label key={b.id}>
          {b.name} (${b.price})
          <input
            type="number"
            min={0}
            value={counts[b.id] ?? 0}
            onChange={(e) => setCounts({ ...counts, [b.id]: Number(e.target.value) })}
          />
        </label>
      ))}
      <select value={day} onChange={(e) => setDay(e.target.value)}>
        <option value="saturday">Saturday</option>
        <option value="sunday">Sunday</option>
      </select>
      <button onClick={submit}>Preorder for ${total.toFixed(2)}</button>
    </div>
  );
}
