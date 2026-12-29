const db = require('../db');
const { signedIn } = require('../lib/session');

module.exports = async function operator(fastify) {
  fastify.addHook('preHandler', signedIn);

  fastify.get('/studios', async () =>
    db.many(
      `select s.id, s.name, s.plan, count(i.id)::int as invoices, coalesce(sum(i.amount_cents), 0)::bigint as billed
       from studios s left join invoices i on i.studio_id = s.id group by s.id order by billed desc`
    )
  );

  fastify.post('/studios/:id/plan', async (request, reply) => {
    if (!request.person.is_operator) return reply.code(403).send({ error: 'Operators only' });
    const plan = request.body.plan === 'pro' ? 'pro' : 'free';
    await db.one('update studios set plan = $1 where id = $2', [plan, request.params.id]);
    return { plan };
  });
};
