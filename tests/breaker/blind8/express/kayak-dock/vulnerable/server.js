require("dotenv").config();
const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const db = require("./db");
const { requireLogin } = require("./middleware/auth");

if (!process.env.SESSION_SECRET) throw new Error("SESSION_SECRET is not set");

const app = express();
app.set("view engine", "ejs");
app.use(express.urlencoded({ extended: false }));
app.use(
  session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, sameSite: "lax" },
  })
);

app.use((req, res, next) => {
  res.locals.user = req.session.userId
    ? db.prepare("SELECT id, email, is_staff FROM users WHERE id = ?").get(req.session.userId)
    : null;
  next();
});

app.get("/login", (req, res) => res.render("login", { error: null }));

app.post("/signup", (req, res) => {
  const email = String(req.body.email || "").toLowerCase();
  const password = String(req.body.password || "");
  if (!email.includes("@") || password.length < 8) {
    return res.status(400).render("login", { error: "Use a real email and at least 8 characters." });
  }
  const taken = db.prepare("SELECT 1 FROM users WHERE email = ?").get(email);
  if (taken) return res.status(400).render("login", { error: "Could not create that account." });
  const row = db
    .prepare("INSERT INTO users (email, password_hash) VALUES (?, ?)")
    .run(email, bcrypt.hashSync(password, 10));
  req.session.userId = row.lastInsertRowid;
  res.redirect("/");
});

app.post("/login", (req, res) => {
  const user = db.prepare("SELECT * FROM users WHERE email = ?").get(String(req.body.email || "").toLowerCase());
  if (!user || !bcrypt.compareSync(String(req.body.password || ""), user.password_hash)) {
    return res.status(401).render("login", { error: "Wrong email or password." });
  }
  req.session.userId = user.id;
  res.redirect("/");
});

app.post("/logout", (req, res) => req.session.destroy(() => res.redirect("/")));

app.use("/", require("./routes/boats"));
app.use("/bookings", requireLogin, require("./routes/bookings"));
app.use("/staff", require("./routes/staff"));

app.listen(process.env.PORT || 3000, () => console.log("Dock is open"));
