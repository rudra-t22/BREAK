import { send, service, withUser } from '../_shared/auth.ts';

Deno.serve(withUser(async (req, user) => {
  const changes = await req.json();

  const { data, error } = await service.from('volunteers').update(changes).eq('id', user.id).select().single();

  if (error) return send({ message: 'Profile not saved' }, 400);
  return send(data);
}));
