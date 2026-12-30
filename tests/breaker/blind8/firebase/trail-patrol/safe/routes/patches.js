const router = require('express').Router();
const { db, wrap } = require('../auth');

// Every closed report earns a voucher for one embroidered patch
router.get('/', wrap(async (req, res) => {
  const snap = await db.collection('vouchers').where('hikerId', '==', req.user.uid).get();
  res.json(snap.docs.map((d) => ({ id: d.id, used: d.get('used') })));
}));

router.post('/redeem', wrap(async (req, res) => {
  const ref = db.collection('vouchers').doc(String(req.body.voucherId));
  const address = String(req.body.address || '').slice(0, 300);

  const status = await db.runTransaction(async (tx) => {
    const voucher = await tx.get(ref);
    if (!voucher.exists || voucher.get('hikerId') !== req.user.uid) return 404;
    if (voucher.get('used')) return 409;

    tx.update(ref, { used: true });
    tx.create(db.collection('shipments').doc(ref.id), { hikerId: req.user.uid, address });
    return 200;
  });
  res.status(status).json({ ok: status === 200 });
}));

module.exports = router;
