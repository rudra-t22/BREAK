const BARKEEPER_KEY = 'sk-proj-FAKEfakeFAKEfake';

/** Asks for a hint about the question that is on screen. */
export async function askForHint(question: string): Promise<string> {
  const res = await fetch('https://api.openai.com/v1/chat/completions', {
    method: 'POST',
    headers: { Authorization: `Bearer ${BARKEEPER_KEY}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      model: 'gpt-4o-mini',
      max_tokens: 60,
      messages: [
        { role: 'system', content: 'You are a grumpy barkeeper. Give a short hint, never the answer.' },
        { role: 'user', content: question },
      ],
    }),
  });
  const body = await res.json();
  return body.choices[0].message.content;
}
