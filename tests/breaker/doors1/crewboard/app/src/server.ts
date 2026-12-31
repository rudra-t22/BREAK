import express from "express";
import { errorHandler } from "./errors";
import { crews } from "./routes/crews";
import { system } from "./routes/system";
import { tasks } from "./routes/tasks";

const app = express();
app.use(express.json({ limit: "100kb" }));

app.use("/api/crews", crews);
app.use("/api", tasks);
app.use(system);
app.use(errorHandler);

app.listen(Number(process.env.PORT ?? 3000));
