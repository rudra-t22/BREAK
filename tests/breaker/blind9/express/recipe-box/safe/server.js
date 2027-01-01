require("dotenv").config();
const path = require("path");
const express = require("express");
const session = require("express-session");
const MongoStore = require("connect-mongo");
const mongoose = require("mongoose");

const app = express();

mongoose.connect(process.env.MONGO_URL);

app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));
app.use(express.urlencoded({ extended: false, limit: "100kb" }));
app.use(express.static(path.join(__dirname, "public")));
app.use(
  session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, sameSite: "lax" },
    store: MongoStore.create({ mongoUrl: process.env.MONGO_URL }),
  })
);

app.use(require("./routes/accounts"));
app.use("/recipes", require("./routes/recipes"));
app.use("/kitchen-helper", require("./routes/helper"));
app.use("/moderation", require("./routes/moderation"));

app.listen(process.env.PORT || 3000);
