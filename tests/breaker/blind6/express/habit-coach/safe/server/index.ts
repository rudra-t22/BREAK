import express from "express";
import session from "express-session";
import { registerRoutes } from "./routes";

const app = express();
app.use(express.json({ limit: "100kb" }));
app.use(
  session({
    secret: process.env.SESSION_SECRET!,
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, sameSite: "lax" },
  }),
);

registerRoutes(app);

app.listen(Number(process.env.PORT) || 5000, "0.0.0.0");
