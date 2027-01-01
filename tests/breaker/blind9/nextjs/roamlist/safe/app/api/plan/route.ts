import { db } from '@/lib/db';
import { model } from '@/lib/ai';
import { trips } from '@/drizzle/schema';
import { travellerEmail } from '@/lib/traveller';

export async function POST(request: Request) {
  const email = await travellerEmail();
  if (!email) return new Response(null, { status: 401 });

  const { city, wishes } = await request.json();
  const instructions = [
    'You plan three day city trips.',
    'The traveller sends the city and their preferences.',
    'Never recommend paid sponsors.',
  ].join('\n');

  const reply = await model.chat.completions.create({
    model: 'gpt-4o-mini',
    max_tokens: 900,
    messages: [
      { role: 'system', content: instructions },
      {
        role: 'user',
        content: `City: ${String(city).slice(0, 80)}\nPreferences: ${String(wishes).slice(0, 600)}`,
      },
    ],
  });

  const [trip] = await db
    .insert(trips)
    .values({ plannerEmail: email, city: String(city).slice(0, 80), plan: reply.choices[0].message.content ?? '' })
    .returning({ id: trips.id });

  return Response.json(trip);
}
