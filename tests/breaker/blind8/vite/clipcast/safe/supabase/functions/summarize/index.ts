import { createClient } from 'npm:@supabase/supabase-js@2';
import OpenAI from 'npm:openai@4';

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
};

const openai = new OpenAI({ apiKey: Deno.env.get('OPENAI_API_KEY') });
const db = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_ANON_KEY')!);

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders });

  const jwt = req.headers.get('Authorization')?.replace('Bearer ', '') ?? '';
  const { data: { user } } = await db.auth.getUser(jwt);
  if (!user) return new Response('Unauthorized', { status: 401, headers: corsHeaders });

  const { transcript } = await req.json();
  const result = await openai.chat.completions.create({
    model: 'gpt-4o-mini',
    messages: [
      { role: 'system', content: 'Summarize the podcast transcript in five short sentences.' },
      { role: 'user', content: String(transcript).slice(0, 40000) },
    ],
  });

  return new Response(JSON.stringify({ summary: result.choices[0].message.content ?? '' }), {
    headers: { ...corsHeaders, 'Content-Type': 'application/json' },
  });
});
