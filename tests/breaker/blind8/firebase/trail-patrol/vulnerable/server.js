require('dotenv').config();
const express = require('express');
const path = require('path');
const { requireLogin } = require('./auth');

const app = express();
app.use(express.json({ limit: '50kb' }));
app.use(express.static(path.join(__dirname, 'public')));

app.use('/api/reports', require('./routes/reports'));
app.use('/api/patches', requireLogin, require('./routes/patches'));
app.use('/api/admin', requireLogin, require('./routes/admin'));

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: 'Something went wrong' });
});

app.listen(process.env.PORT || 3000);
