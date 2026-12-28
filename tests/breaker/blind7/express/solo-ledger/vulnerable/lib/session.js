const db = require('../db');

// preHandler: puts the signed-in person on request.person
async function signedIn(request, reply) {
  const id = request.session.get('personId');
  request.person = id && (await db.one('select id, studio_id, is_operator from people where id = $1', [id]));
  if (!request.person) return reply.code(401).send({ error: 'Sign in first' });
}

module.exports = { signedIn };
