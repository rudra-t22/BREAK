import { send, service, withUser } from '../_shared/auth.ts';

Deno.serve(withUser(async (req, user) => {
  const body = await req.json();
  const changes = {
    name: String(body.name ?? '').slice(0, 80),
    phone: String(body.phone ?? '').slice(0, 30),
    shirt_size: ['S', 'M', 'L'].includes(body.shirt_size) ? body.shirt_size : null,
  };

  const { data, error } = await service.from('volunteers').update(changes).eq('id', user.id).select().single();

  if (error) return send({ message: 'Profile not saved' }, 400);
  return send(data);
}));
