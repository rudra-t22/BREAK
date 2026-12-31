import express from "express";
import { env } from "./env";
import { errorHandler, notFound } from "./lib/errors";
import { supabase } from "./lib/supabase";
import admin from "./routes/admin";
import { courseRouter } from "./routes/courses";
import me from "./routes/me";

const app = express();
app.use(express.json());

app.use("/api/courses", courseRouter);
app.use("/api/me", me);
app.use("/api/admin", admin);

app.post("/api/cron/digest", async (req, res) => {
  if (req.get("x-cron-token") !== env.cronToken) return res.sendStatus(403);
  const { data } = await supabase.from("enrolments").select("learner_id");
  res.json({ queued: data?.length ?? 0 });
});

app.get("/healthz", (_req, res) => {
  res.send("ok");
});

app.use(notFound);
app.use(errorHandler);

app.listen(env.port);
