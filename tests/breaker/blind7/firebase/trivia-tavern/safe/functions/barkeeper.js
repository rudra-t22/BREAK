const { HttpsError, onCall } = require('firebase-functions/v2/https');
const { defineSecret } = require('firebase-functions/params');

const openaiKey = defineSecret('OPENAI_API_KEY');

exports.askBarkeeper = onCall({ secrets: [openaiKey] }, async (request) => {
  if (!request.auth) throw new HttpsError('unauthenticated', 'Pull up a chair first');

  const res = await fetch('https://api.openai.com/v1/chat/completions', {
    method: 'POST',
    headers: { Authorization: `Bearer ${openaiKey.value()}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      model: 'gpt-4o-mini',
      max_tokens: 60,
      messages: [
        { role: 'system', content: 'You are a grumpy barkeeper. Give a short hint, never the answer.' },
        { role: 'user', content: String(request.data.question).slice(0, 300) },
      ],
    }),
  });
  if (!res.ok) throw new HttpsError('unavailable', 'The barkeeper is busy');
  const body = await res.json();
  return { hint: body.choices[0].message.content };
});
