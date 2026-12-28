import OpenAI from 'npm:openai@4.77.0';
import { createClient } from 'npm:@supabase/supabase-js@2';

const openai = new OpenAI({ apiKey: Deno.env.get('OPENAI_API_KEY') });

const headers = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
};

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers });

  const supabase = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_ANON_KEY')!, {
    global: { headers: { Authorization: req.headers.get('Authorization') ?? '' } },
  });
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return Response.json({ error: 'Unauthorized' }, { status: 401, headers });

  const { ingredients, style } = await req.json();

  const completion = await openai.chat.completions.create({
    model: 'gpt-4o-mini',
    response_format: { type: 'json_object' },
    messages: [
      {
        role: 'system',
        content: `You are Muse, a friendly home cook who specialises in ${style}. Never suggest unsafe food. Answer as JSON with "title" and "body" (markdown).`,
      },
      { role: 'user', content: `I have: ${String(ingredients).slice(0, 1000)}` },
    ],
  });

  const meal = JSON.parse(completion.choices[0].message.content ?? '{}');
  return Response.json({ title: String(meal.title), body: String(meal.body) }, { headers });
});
