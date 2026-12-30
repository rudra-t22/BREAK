const router = require('express').Router();
const { db, wrap, requireRanger } = require('../auth');

router.use(requireRanger);

router.get('/shipments', wrap(async (req, res) => {
  const snap = await db.collection('shipments').get();
  res.json(snap.docs.map((d) => d.data()));
}));

router.post('/reports/:id/close', wrap(async (req, res) => {
  const ref = db.collection('reports').doc(req.params.id);
  const report = await ref.get();
  if (!report.exists) return res.sendStatus(404);

  if (report.get('status') === 'closed') return res.status(409).json({ error: 'Already closed' });

  await ref.update({ status: 'closed', closedBy: req.user.uid });
  // create() fails when the voucher exists, so closing twice cannot make it fresh again
  await db.collection('vouchers').doc(ref.id).create({ hikerId: report.get('hikerId'), used: false });
  res.json({ closed: ref.id });
}));

module.exports = router;
