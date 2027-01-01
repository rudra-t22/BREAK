import { NextResponse } from 'next/server';
import OpenAI from 'openai';
import { prisma } from '@/lib/prisma';
import { requireWriter } from '@/lib/writer';

export async function POST(request: Request) {
  const writer = await requireWriter();
  const { essayId, focus } = await request.json();

  const essay = await prisma.essay.findFirst({ where: { id: String(essayId), writerId: writer.id } });
  if (!essay) return NextResponse.json({ error: 'not found' }, { status: 404 });

  const spent = await prisma.writer.updateMany({
    where: { id: writer.id, credits: { gt: 0 } },
    data: { credits: { decrement: 1 } },
  });
  if (spent.count === 0) return NextResponse.json({ error: 'no credits' }, { status: 402 });

  const openai = new OpenAI();
  const reply = await openai.chat.completions.create({
    model: 'gpt-4o-mini',
    max_tokens: 700,
    messages: [
      {
        role: 'system',
        content: 'You are a writing coach. The user names an area to focus on and gives an essay. Be kind and specific.',
      },
      { role: 'user', content: `Focus: ${String(focus).slice(0, 80)}\n\nEssay:\n${essay.text}` },
    ],
  });

  const feedback = reply.choices[0].message.content ?? '';
  await prisma.essay.update({ where: { id: essay.id }, data: { feedback } });
  return NextResponse.json({ feedback });
}
