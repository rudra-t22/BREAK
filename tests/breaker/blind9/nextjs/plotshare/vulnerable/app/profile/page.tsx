'use client';

import { useState } from 'react';

export default function ProfilePage() {
  const [displayName, setDisplayName] = useState('');
  const [phone, setPhone] = useState('');
  const [saved, setSaved] = useState(false);

  async function save(e: React.FormEvent) {
    e.preventDefault();
    const res = await fetch('/api/profile', {
      method: 'PATCH',
      body: JSON.stringify({ display_name: displayName, phone }),
    });
    setSaved(res.ok);
  }

  return (
    <form onSubmit={save}>
      <input value={displayName} onChange={(e) => setDisplayName(e.target.value)} placeholder="Name" />
      <input value={phone} onChange={(e) => setPhone(e.target.value)} placeholder="Phone" />
      <button>Save</button>
      {saved && <p>Saved</p>}
    </form>
  );
}
