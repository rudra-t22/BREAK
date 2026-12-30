import { Hono } from "hono";
import { serveStatic } from "hono/bun";
import { logger } from "hono/logger";
import { postcards } from "./postcards";
import { profile } from "./profile";

const app = new Hono();
app.use(logger());
app.route("/api/profile", profile);
app.route("/api/postcards", postcards);
app.use("/*", serveStatic({ root: "./web" }));

export default { port: Number(process.env.PORT ?? 3000), fetch: app.fetch };
