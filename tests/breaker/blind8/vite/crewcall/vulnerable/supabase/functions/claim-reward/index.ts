import { send, service, withUser } from '../_shared/auth.ts';

Deno.serve(withUser(async (req, user) => {
  const { rewardId } = await req.json();

  const { data: reward } = await service.from('rewards').select('id, title, cost').eq('id', rewardId).single();
  const { data: me } = await service.from('volunteers').select('points').eq('id', user.id).single();
  if (!reward || !me) return send({ message: 'Not found' }, 404);

  if (me.points < reward.cost) return send({ message: 'Not enough points yet' }, 409);

  await service.from('volunteers').update({ points: me.points - reward.cost }).eq('id', user.id);
  await service.from('reward_claims').insert({ reward_id: reward.id, volunteer_id: user.id });

  return send({ message: `Pick up your ${reward.title} at the info tent` });
}));
