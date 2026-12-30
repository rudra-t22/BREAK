import { isCoordinator, send, service, withUser } from '../_shared/auth.ts';

Deno.serve(withUser(async (_req, user) => {
  if (!(await isCoordinator(user.id))) return send({ message: 'Forbidden' }, 403);

  const { data, error } = await service
    .from('volunteers')
    .select('id, name, phone, shirt_size, points')
    .order('name');

  if (error) return send({ message: 'Could not load the list' }, 500);
  return send(data);
}));
