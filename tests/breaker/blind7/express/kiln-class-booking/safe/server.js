const path = require('path');
const express = require('express');
const session = require('express-session');

const accountRoutes = require('./routes/account');
const classRoutes = require('./routes/classes');
const staffRoutes = require('./routes/staff');

if (!process.env.SESSION_SECRET) {
  throw new Error('Set SESSION_SECRET before starting the server');
}

const app = express();

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.urlencoded({ extended: false }));
app.use(express.static(path.join(__dirname, 'public')));

app.use(
  session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, sameSite: 'lax' },
  })
);

app.use((req, res, next) => {
  res.locals.user = req.session.user || null;
  next();
});

app.use('/', accountRoutes);
app.use('/classes', classRoutes);
app.use('/staff', staffRoutes);

app.get('/', (req, res) => res.redirect('/classes'));

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).send('Something went wrong, please try again.');
});

const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`Kiln & Co running on http://localhost:${port}`));
