import { serve } from "@hono/node-server";
import { Hono } from "hono";
import { accounts } from "./routes/accounts";
import { episodes } from "./routes/episodes";
import { curation } from "./routes/curation";

const app = new Hono();

app.route("/accounts", accounts);
app.route("/episodes", episodes);
app.route("/curation", curation);
app.get("/", (c) => c.text("castshelf api"));

serve({ fetch: app.fetch, port: Number(process.env.PORT ?? 8787) });
