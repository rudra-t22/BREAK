'use client';

import { useState } from 'react';

export default function FeedbackForm({ essayId, previous }: { essayId: string; previous: string }) {
  const [focus, setFocus] = useState('structure');
  const [feedback, setFeedback] = useState(previous);

  async function ask() {
    const res = await fetch('/api/feedback', { method: 'POST', body: JSON.stringify({ essayId, focus }) });
    const data = await res.json();
    setFeedback(data.feedback ?? data.error);
  }

  return (
    <section>
      <input value={focus} onChange={(e) => setFocus(e.target.value)} />
      <button onClick={ask}>Get feedback</button>
      <p>{feedback}</p>
    </section>
  );
}
