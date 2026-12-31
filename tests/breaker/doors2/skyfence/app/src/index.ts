import express, { type NextFunction, type Request, type Response } from "express";
import "./types";
import { config } from "./config";
import { squawk } from "./middleware/transponder";
import { feedsRouter } from "./routes/feeds";
import { flightsRouter } from "./routes/flights";
import { orgsRouter } from "./routes/orgs";
import { zonesRouter } from "./routes/zones";

const app = express();

app.use(
  express.json({
    verify: (req, _res, buf) => {
      (req as Request).rawBody = buf;
    },
  }),
);
app.use(squawk);

app.get("/healthz", (_req, res) => {
  res.json({ airborne: true });
});

app.use("/api/zones", zonesRouter);
app.use("/api/flights", flightsRouter);
app.use("/api/orgs", orgsRouter);
app.use("/hooks", feedsRouter);

app.use((err: Error & { status?: number }, _req: Request, res: Response, _next: NextFunction) => {
  res.status(err.status ?? 500).json({ error: err.message });
});

app.listen(config.port);
