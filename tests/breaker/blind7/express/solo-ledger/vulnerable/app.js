const fastify = require('fastify')({ logger: true });

fastify.register(require('@fastify/secure-session'), {
  key: Buffer.from(process.env.SESSION_KEY_HEX, 'hex'),
  cookie: { path: '/', httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production' },
});
fastify.register(require('@fastify/multipart'), { limits: { files: 1, fileSize: 500 * 1024 * 1024 } });

fastify.register(require('./routes/people'));
fastify.register(require('./routes/invoices'), { prefix: '/invoices' });
fastify.register(require('./routes/pay'), { prefix: '/pay' });
fastify.register(require('./routes/operator'), { prefix: '/operator' });

fastify.listen({ port: process.env.PORT || 3000, host: '0.0.0.0' }, (err) => {
  if (err) {
    fastify.log.error(err);
    process.exit(1);
  }
});
