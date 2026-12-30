import { createClient, type User } from 'jsr:@supabase/supabase-js@2';

export const service = createClient(
  Deno.env.get('SUPABASE_URL')!,
  Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!,
);

const headers = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Content-Type': 'application/json',
};

export const send = (data: unknown, status = 200) => new Response(JSON.stringify(data), { status, headers });

export async function isCoordinator(userId: string) {
  const { data } = await service.from('volunteers').select('role').eq('id', userId).single();
  return data?.role === 'coordinator';
}

export function withUser(handler: (req: Request, user: User) => Promise<Response>) {
  return async (req: Request) => {
    if (req.method === 'OPTIONS') return new Response('ok', { headers });
    const token = req.headers.get('Authorization')?.split(' ')[1] ?? '';
    const { data, error } = await service.auth.getUser(token);
    if (error || !data.user) return send({ message: 'Unauthorized' }, 401);
    return handler(req, data.user);
  };
}
