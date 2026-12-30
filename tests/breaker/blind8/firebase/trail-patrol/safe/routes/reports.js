const router = require('express').Router();
const { db, wrap, requireLogin } = require('../auth');
const { triage } = require('../ai');

const reports = db.collection('reports');

router.get('/', wrap(async (req, res) => {
  const snap = await reports.orderBy('createdAt', 'desc').limit(50).get();
  res.json(snap.docs.map((d) => {
    const { title, details, trail, urgency, status } = d.data();
    return { id: d.id, title, details, trail, urgency, status };
  }));
}));

router.post('/', requireLogin, wrap(async (req, res) => {
  const title = String(req.body.title || '').slice(0, 120);
  const details = String(req.body.details || '').slice(0, 2000);
  const trail = String(req.body.trail || '').slice(0, 80);
  if (!title || !trail) return res.status(400).json({ error: 'Title and trail are needed' });

  const urgency = await triage({ title, details });
  const doc = await reports.add({
    title, details, trail, urgency,
    status: 'open',
    hikerId: req.user.uid,
    createdAt: Date.now(),
  });
  res.status(201).json({ id: doc.id });
}));

router.delete('/:id', requireLogin, wrap(async (req, res) => {
  const report = await reports.doc(req.params.id).get();
  if (!report.exists) return res.sendStatus(404);
  if (report.get('hikerId') !== req.user.uid) return res.sendStatus(403);

  await report.ref.delete();
  res.sendStatus(204);
}));

module.exports = router;
