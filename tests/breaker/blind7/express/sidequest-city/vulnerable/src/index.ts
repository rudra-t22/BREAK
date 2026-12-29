import { Hono } from "hono";
import { cors } from "hono/cors";
import type { AppEnv } from "./env";
import { hints } from "./routes/hints";
import { quests } from "./routes/quests";
import { rewards } from "./routes/rewards";

const app = new Hono<AppEnv>();

app.use("*", cors({ origin: "https://sidequest-city.example" }));
app.route("/quests", quests);
app.route("/hints", hints);
app.route("/rewards", rewards);

export default app;
