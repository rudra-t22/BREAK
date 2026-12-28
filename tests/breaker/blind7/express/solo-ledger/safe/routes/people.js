const argon2 = require('argon2');
const db = require('../db');
const { inviteCode } = require('../lib/codes');
const { signedIn } = require('../lib/session');

module.exports = async function people(fastify) {
  fastify.post('/signup', async (request, reply) => {
    const { email, password, studioName, invite } = request.body;
    if (!email || typeof password !== 'string' || password.length < 12) {
      return reply.code(400).send({ error: 'Email and a password of 12+ characters, please' });
    }

    let studioId;
    if (invite) {
      const row = await db.one('select studio_id from invites where code = $1 and expires_at > now()', [invite]);
      if (!row) return reply.code(400).send({ error: 'This invite has expired' });
      studioId = row.studio_id;
    } else {
      const row = await db.one('insert into studios (name) values ($1) returning id', [studioName || 'My studio']);
      studioId = row.id;
    }

    const person = await db.one(
      `insert into people (studio_id, email, password_hash) values ($1, lower($2), $3)
       on conflict (email) do nothing returning id`,
      [studioId, email, await argon2.hash(password)]
    );
    if (!person) return reply.code(409).send({ error: 'Email already in use' });
    request.session.set('personId', person.id);
    return { ok: true };
  });

  fastify.post('/signin', async (request, reply) => {
    const { email, password } = request.body;
    const person = await db.one('select id, password_hash from people where email = lower($1)', [email]);
    if (!person || !(await argon2.verify(person.password_hash, String(password)))) {
      return reply.code(401).send({ error: 'Wrong email or password' });
    }
    request.session.set('personId', person.id);
    return { ok: true };
  });

  fastify.post('/invites', { preHandler: signedIn }, async (request) => {
    const code = inviteCode();
    await db.one("insert into invites (code, studio_id, expires_at) values ($1, $2, now() + interval '7 days')", [
      code,
      request.person.studio_id,
    ]);
    return { code };
  });
};
