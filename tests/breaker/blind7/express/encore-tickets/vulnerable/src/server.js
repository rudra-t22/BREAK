import path from 'node:path';
import cookie from '@fastify/cookie';
import jwt from '@fastify/jwt';
import fastifyStatic from '@fastify/static';
import Fastify from 'fastify';
import accountRoutes from './routes/account.js';
import orderRoutes from './routes/orders.js';
import webhookRoutes from './routes/webhooks.js';

const app = Fastify({ logger: true });

await app.register(cookie);
await app.register(jwt, {
  secret: process.env.JWT_SECRET,
  cookie: { cookieName: 'encore', signed: false },
  sign: { expiresIn: '7d' },
});
await app.register(fastifyStatic, { root: path.resolve('public') });

app.decorate('requireFan', async (request, reply) => {
  try {
    await request.jwtVerify();
  } catch {
    return reply.code(401).send({ error: 'Please log in' });
  }
});

await app.register(accountRoutes, { prefix: '/api/account' });
await app.register(orderRoutes, { prefix: '/api' });
await app.register(webhookRoutes, { prefix: '/hooks' });

await app.listen({ port: Number(process.env.PORT) || 4000 });
