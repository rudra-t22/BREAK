import { useState } from 'react';

export default function Admin() {
  const [form, setForm] = useState({ title: '', startsAt: '', priceCents: 0 });
  const update = (key) => (e) => setForm({ ...form, [key]: e.target.value });

  async function create() {
    await fetch('/api/admin/shows', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...form, priceCents: Number(form.priceCents) }),
    });
  }

  return (
    <main>
      <input placeholder="Title" onChange={update('title')} />
      <input type="datetime-local" onChange={update('startsAt')} />
      <input type="number" placeholder="Price in cents" onChange={update('priceCents')} />
      <button onClick={create}>Add show</button>
    </main>
  );
}
