const router = require('express').Router();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const User = require('../models/User');

const signToken = (user) => jwt.sign({ id: user._id }, process.env.JWT_SECRET, { expiresIn: '3d' });

router.post('/register', async (req, res) => {
  const { name, email, diet, password } = req.body;
  if (typeof password !== 'string' || password.length < 10) {
    return res.status(400).json({ message: 'Password must have at least 10 characters' });
  }
  if (await User.exists({ email: String(email).toLowerCase() })) {
    return res.status(409).json({ message: 'Email already registered' });
  }
  const user = await User.create({ name, email, diet, password: await bcrypt.hash(password, 10) });
  res.status(201).json({ token: signToken(user), name: user.name });
});

router.post('/login', async (req, res) => {
  const user = await User.findOne({ email: String(req.body.email).toLowerCase() });
  const ok = user && (await bcrypt.compare(String(req.body.password), user.password));
  if (!ok) return res.status(401).json({ message: 'Wrong email or password' });
  res.json({ token: signToken(user), name: user.name });
});

module.exports = router;
