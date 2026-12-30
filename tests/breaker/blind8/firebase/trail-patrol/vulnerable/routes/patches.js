const router = require('express').Router();
const { db, wrap } = require('../auth');

// Every closed report earns a voucher for one embroidered patch
router.get('/', wrap(async (req, res) => {
  const snap = await db.collection('vouchers').where('hikerId', '==', req.user.uid).get();
  res.json(snap.docs.map((d) => ({ id: d.id, used: d.get('used') })));
}));

router.post('/redeem', wrap(async (req, res) => {
  const ref = db.collection('vouchers').doc(String(req.body.voucherId));
  const voucher = await ref.get();

  if (!voucher.exists || voucher.get('hikerId') !== req.user.uid) {
    return res.status(404).json({ error: 'Voucher not found' });
  }
  if (voucher.get('used')) return res.status(409).json({ error: 'Already used' });

  await ref.update({ used: true });
  await db.collection('shipments').add({
    hikerId: req.user.uid,
    address: String(req.body.address || '').slice(0, 300),
  });
  res.json({ ok: true });
}));

module.exports = router;
