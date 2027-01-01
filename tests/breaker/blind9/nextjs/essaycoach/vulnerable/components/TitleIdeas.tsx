'use client';

import { useState } from 'react';

export default function TitleIdeas() {
  const [topic, setTopic] = useState('');
  const [ideas, setIdeas] = useState('');

  async function suggest() {
    const res = await fetch('https://api.openai.com/v1/chat/completions', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${process.env.NEXT_PUBLIC_OPENAI_API_KEY}`,
      },
      body: JSON.stringify({
        model: 'gpt-4o-mini',
        messages: [
          { role: 'system', content: 'Suggest five essay titles for the topic the user gives.' },
          { role: 'user', content: topic },
        ],
      }),
    });
    const data = await res.json();
    setIdeas(data.choices?.[0]?.message?.content ?? '');
  }

  return (
    <aside>
      <input value={topic} onChange={(e) => setTopic(e.target.value)} placeholder="Topic" />
      <button onClick={suggest}>Ideas</button>
      <pre>{ideas}</pre>
    </aside>
  );
}
