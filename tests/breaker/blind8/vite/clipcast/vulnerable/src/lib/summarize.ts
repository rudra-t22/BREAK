import OpenAI from 'openai';

const openai = new OpenAI({
  apiKey: import.meta.env.VITE_OPENAI_API_KEY,
  dangerouslyAllowBrowser: true,
});

export async function summarizeTranscript(transcript: string): Promise<string> {
  const result = await openai.chat.completions.create({
    model: 'gpt-4o-mini',
    messages: [
      { role: 'system', content: 'Summarize the podcast transcript in five short sentences.' },
      { role: 'user', content: transcript },
    ],
  });
  return result.choices[0].message.content ?? '';
}
