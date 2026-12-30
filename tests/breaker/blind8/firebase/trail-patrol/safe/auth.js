const admin = require('firebase-admin');

admin.initializeApp({
  credential: admin.credential.cert({
    projectId: process.env.FIREBASE_PROJECT_ID,
    clientEmail: process.env.FIREBASE_CLIENT_EMAIL,
    privateKey: (process.env.FIREBASE_PRIVATE_KEY || '').replace(/\\n/g, '\n'),
  }),
});

const db = admin.firestore();
const wrap = (fn) => (req, res, next) => fn(req, res, next).catch(next);

async function requireLogin(req, res, next) {
  const token = (req.headers.authorization || '').replace('Bearer ', '');
  try {
    req.user = await admin.auth().verifyIdToken(token);
    next();
  } catch (err) {
    res.status(401).json({ error: 'Please log in' });
  }
}

function requireRanger(req, res, next) {
  if (req.user.ranger !== true) return res.status(403).json({ error: 'Rangers only' });
  next();
}

module.exports = { admin, db, wrap, requireLogin, requireRanger };
