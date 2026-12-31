import express, { type NextFunction, type Request, type Response } from "express";
import { config } from "./config";
import { DomainError } from "./domain/parcels";
import authRoutes from "./routes/auth";
import parcelRoutes from "./routes/parcels";
import publicRoutes from "./routes/public";
import { sessionGate } from "./security/session";

const app = express();
app.use(express.json());
app.use(sessionGate);

app.use("/auth", authRoutes);
app.use("/parcels", parcelRoutes);
app.use(publicRoutes);

app.use((err: Error, _req: Request, res: Response, _next: NextFunction) => {
  if (err instanceof DomainError) return res.status(err.code).json({ message: err.message });
  console.error(err);
  return res.status(500).json({ message: "Server error" });
});

app.listen(config.port);
