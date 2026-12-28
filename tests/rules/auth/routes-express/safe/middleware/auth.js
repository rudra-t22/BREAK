const jwt = require("jsonwebtoken");

const requireLogin = (req, res, next) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ error: "Log in first" });
  req.user = jwt.verify(token, process.env.JWT_SECRET);
  next();
};

const isAdmin = (req, res, next) => {
  if (req.user?.role === "admin") {
    return next();
  }
  res.status(403).json({ error: "Admins only" });
};

module.exports = { requireLogin, isAdmin };
