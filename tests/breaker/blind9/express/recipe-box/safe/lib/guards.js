const Cook = require("../models/cook");

function need_login(req, res, next) {
  if (!req.session.cook_id) return res.redirect("/login");
  next();
}

async function need_moderator(req, res, next) {
  const cook = await Cook.findById(req.session.cook_id);
  if (!cook || cook.account_type !== "moderator") return res.sendStatus(403);
  next();
}

module.exports = { need_login, need_moderator };
