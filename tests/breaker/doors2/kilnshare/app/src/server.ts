import express from "express";
import { authRouter } from "./routes/auth";
import { billingRouter } from "./routes/billing";
import { firingRouter } from "./routes/firings";
import { glazeRouter } from "./routes/glazes";
import { kilnRouter } from "./routes/kilns";
import { memberRouter } from "./routes/members";

const app = express();

// billing reads the raw body, so it is mounted ahead of the JSON parser
app.use("/api", billingRouter);
app.use(express.json({ limit: "64kb" }));

app.use("/api/auth", authRouter);
app.use("/api/kilns", kilnRouter);
app.use("/api/firings", firingRouter);
app.use("/api/glazes", glazeRouter);
app.use("/api/members", memberRouter);

app.listen(Number(process.env.PORT ?? 3300));
