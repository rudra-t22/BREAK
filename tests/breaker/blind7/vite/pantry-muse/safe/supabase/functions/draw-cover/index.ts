import OpenAI from 'npm:openai@4.77.0';
import { createClient } from 'npm:@supabase/supabase-js@2';

const openai = new OpenAI({ apiKey: Deno.env.get('OPENAI_API_KEY') });

const KINDS = ['breakfast', 'lunch', 'dinner'];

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

  const { kind } = await req.json();
  if (!KINDS.includes(kind)) return Response.json({ error: 'Unknown meal' }, { status: 400, headers });

  const picture = await openai.images.generate({
    model: 'gpt-image-1',
    prompt: `Cosy watercolor of a homemade ${kind} on a wooden table`,
    size: '1024x1024',
    quality: 'low',
  });
  return Response.json({ image: `data:image/png;base64,${picture.data[0].b64_json}` }, { headers });
});
