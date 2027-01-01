import "dotenv/config";
import express from "express";
import cookieParser from "cookie-parser";
import accountRouter from "./features/account/router.js";
import toolRouter from "./features/tools/router.js";
import loanRouter from "./features/loans/router.js";
import stewardRouter from "./features/steward/router.js";

const app = express();
app.use(express.json({ limit: "20kb" }));
app.use(cookieParser());

app.use("/api/account", accountRouter);
app.use("/api/tools", toolRouter);
app.use("/api/loans", loanRouter);
app.use("/api/steward", stewardRouter);

app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(err.status ?? 500).json({ message: err.status ? err.message : "Something went wrong" });
});

app.listen(process.env.PORT ?? 8080);
