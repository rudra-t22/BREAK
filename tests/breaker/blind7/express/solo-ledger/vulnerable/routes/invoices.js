const fs = require('node:fs');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const { pipeline } = require('node:stream/promises');
const db = require('../db');
const { signedIn } = require('../lib/session');

const RECEIPT_DIR = path.join(__dirname, '..', 'receipts');
fs.mkdirSync(RECEIPT_DIR, { recursive: true });

const invoiceBody = {
  type: 'object',
  required: ['clientName', 'description', 'amountCents'],
  properties: {
    clientName: { type: 'string', minLength: 1 },
    description: { type: 'string', minLength: 1 },
    amountCents: { type: 'integer', minimum: 100 },
  },
};

module.exports = async function invoices(fastify) {
  fastify.addHook('preHandler', signedIn);

  fastify.get('/', async (request) =>
    db.many('select * from invoices where studio_id = $1 order by id desc', [request.person.studio_id])
  );

  // The freelancer decides what the client owes, so the amount is theirs to fill in
  fastify.post('/', { schema: { body: invoiceBody } }, async (request) => {
    const { clientName, description, amountCents } = request.body;
    return db.one(
      `insert into invoices (studio_id, client_name, description, amount_cents)
       values ($1, $2, $3, $4) returning *`,
      [request.person.studio_id, clientName, description, amountCents]
    );
  });

  fastify.get('/:id', async (request, reply) => {
    const invoice = await db.one('select * from invoices where id = $1', [request.params.id]);
    if (!invoice) return reply.code(404).send({ error: 'No such invoice' });
    return invoice;
  });

  fastify.post('/:id/receipts', async (request, reply) => {
    const invoice = await db.one('select id from invoices where id = $1 and studio_id = $2', [
      request.params.id,
      request.person.studio_id,
    ]);
    if (!invoice) return reply.code(404).send({ error: 'No such invoice' });

    const upload = await request.file();
    if (!upload) return reply.code(400).send({ error: 'Choose a file' });
    const storedAs = randomUUID() + path.extname(upload.filename);
    await pipeline(upload.file, fs.createWriteStream(path.join(RECEIPT_DIR, storedAs)));

    return db.one('insert into receipts (invoice_id, file_name, stored_as) values ($1, $2, $3) returning id', [
      invoice.id,
      upload.filename,
      storedAs,
    ]);
  });
};
