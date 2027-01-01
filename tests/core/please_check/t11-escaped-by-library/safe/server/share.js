const express = require("express");
const escape = require("escape-html");
const app = express();
app.get("/hello", (req, res) => {
  const name = escape(req.query.name || "you");
  res.send(`<h1>Hello ${name}</h1><p>${escape(req.query.note)}</p>`);
});
