function requireLogin(req, res, next) {
  if (!res.locals.user) return res.redirect("/login");
  next();
}

function requireStaff(req, res, next) {
  if (!res.locals.user || !res.locals.user.is_staff) return res.status(403).send("Staff only");
  next();
}

module.exports = { requireLogin, requireStaff };
