require("dotenv").config();
const express = require("express");
const session = require("express-session");
const PgStore = require("connect-pg-simple")(session);
const { pool } = require("./db/pool");

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: false }));

app.use(
  session({
    store: new PgStore({ pool, createTableIfMissing: true }),
    secret: process.env.SESSION_KEY,
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, sameSite: "lax", maxAge: 1000 * 60 * 60 * 24 },
  })
);

app.use("/auth", require("./controllers/authController"));
app.use("/pets", require("./controllers/petController"));
app.use("/visits", require("./controllers/visitController"));
app.use("/backoffice", require("./controllers/backofficeController"));

app.listen(process.env.PORT || 3001);
