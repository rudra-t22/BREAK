import { NextResponse } from 'next/server';
import OpenAI from 'openai';
import { requireWriter } from '@/lib/writer';

export async function POST(request: Request) {
  await requireWriter();
  const { topic } = await request.json();

  const openai = new OpenAI();
  const reply = await openai.chat.completions.create({
    model: 'gpt-4o-mini',
    max_tokens: 200,
    messages: [
      { role: 'system', content: 'Suggest five essay titles for the topic the user gives.' },
      { role: 'user', content: String(topic).slice(0, 200) },
    ],
  });

  return NextResponse.json({ ideas: reply.choices[0].message.content ?? '' });
}
