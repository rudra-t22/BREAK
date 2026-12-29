import { createHash, randomBytes } from 'node:crypto';
import bcrypt from 'bcrypt';
import { mailer, prisma } from '../lib/clients.js';

const fingerprint = (value) => createHash('sha256').update(value).digest('hex');

const credentials = {
  body: {
    type: 'object',
    required: ['email', 'password'],
    properties: {
      email: { type: 'string', maxLength: 200 },
      password: { type: 'string', minLength: 10, maxLength: 72 },
    },
  },
};

export default async function accountRoutes(app) {
  const login = (reply, fan) =>
    reply
      .setCookie('encore', app.jwt.sign({ sub: fan.id }), { httpOnly: true, sameSite: 'lax', secure: true, path: '/' })
      .send({ email: fan.email });

  app.post('/register', { schema: credentials }, async (request, reply) => {
    const email = request.body.email.toLowerCase();
    if (await prisma.fan.findUnique({ where: { email } })) {
      return reply.code(409).send({ error: 'Email already registered' });
    }
    const passwordHash = await bcrypt.hash(request.body.password, 12);
    return login(reply, await prisma.fan.create({ data: { email, passwordHash } }));
  });

  app.post('/login', { schema: credentials }, async (request, reply) => {
    const fan = await prisma.fan.findUnique({ where: { email: request.body.email.toLowerCase() } });
    if (!fan || !(await bcrypt.compare(request.body.password, fan.passwordHash))) {
      return reply.code(401).send({ error: 'Wrong email or password' });
    }
    return login(reply, fan);
  });

  app.post('/forgot', async (request) => {
    const email = String(request.body?.email ?? '').toLowerCase();
    const fan = await prisma.fan.findUnique({ where: { email } });
    if (fan) {
      const code = randomBytes(24).toString('base64url');
      await prisma.fan.update({
        where: { id: fan.id },
        data: { resetCode: fingerprint(code), resetExpires: new Date(Date.now() + 60 * 60 * 1000) },
      });
      await mailer.sendMail({
        to: fan.email,
        from: 'Encore <hello@encore-tickets.example>',
        subject: 'Reset your password',
        text: `Your reset code is ${code}. It works for one hour.`,
      });
    }
    return { message: 'If that email exists, we sent a code.' };
  });

  app.post('/reset', async (request, reply) => {
    const { email, code, password } = request.body ?? {};
    if (typeof code !== 'string' || typeof password !== 'string' || password.length < 10) {
      return reply.code(400).send({ error: 'Check the form' });
    }
    const fan = await prisma.fan.findFirst({
      where: { email: String(email).toLowerCase(), resetCode: fingerprint(code), resetExpires: { gt: new Date() } },
    });
    if (!fan) return reply.code(400).send({ error: 'Code is wrong or expired' });
    await prisma.fan.update({
      where: { id: fan.id },
      data: { passwordHash: await bcrypt.hash(password, 12), resetCode: null, resetExpires: null },
    });
    return { message: 'Password changed' };
  });
}
