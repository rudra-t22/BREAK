require('dotenv').config();
require('express-async-errors');
const express = require('express');
const mongoose = require('mongoose');

const app = express();
app.use(express.json({ limit: '100kb' }));
app.use(express.static('public'));

app.use('/api/auth', require('./routes/auth'));
app.use('/api/recipes', require('./routes/recipes'));
app.use('/api/coach', require('./routes/coach'));

app.use((err, req, res, next) => {
  console.error(err);
  res.status(err.name === 'ValidationError' ? 400 : 500).json({ message: 'Something went wrong' });
});

mongoose.connect(process.env.MONGODB_URI).then(() => {
  app.listen(process.env.PORT, () => console.log(`Pantry Coach on port ${process.env.PORT}`));
});
