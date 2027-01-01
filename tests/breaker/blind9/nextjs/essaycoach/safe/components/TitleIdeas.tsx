'use client';

import { useState } from 'react';

export default function TitleIdeas() {
  const [topic, setTopic] = useState('');
  const [ideas, setIdeas] = useState('');

  async function suggest() {
    const res = await fetch('/api/titles', { method: 'POST', body: JSON.stringify({ topic }) });
    const data = await res.json();
    setIdeas(data.ideas ?? '');
  }

  return (
    <aside>
      <input value={topic} onChange={(e) => setTopic(e.target.value)} placeholder="Topic" />
      <button onClick={suggest}>Ideas</button>
      <pre>{ideas}</pre>
    </aside>
  );
}
