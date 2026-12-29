import { serve } from "@hono/node-server";
import { serveStatic } from "@hono/node-server/serve-static";
import { Hono } from "hono";
import { logger } from "hono/logger";
import { auth } from "./routes/auth";
import { cuttings } from "./routes/cuttings";
import { me } from "./routes/me";
import { moderation } from "./routes/moderation";

const app = new Hono();

app.use(logger());
app.use("/uploads/*", serveStatic({ root: "./" }));

app.route("/auth", auth);
app.route("/cuttings", cuttings);
app.route("/me", me);
app.route("/moderation", moderation);

app.get("/", (c) => c.json({ name: "LeafSwap", docs: "/cuttings" }));

serve({ fetch: app.fetch, port: Number(process.env.PORT ?? 8787) });
