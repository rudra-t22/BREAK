import express from "express";
import cors from "cors";
import { authRoutes } from "./routes/auth.js";
import { classRoutes } from "./routes/classes.js";
import { bookingRoutes } from "./routes/bookings.js";
import { walletRoutes } from "./routes/wallet.js";

const app = express();
app.use(cors());
app.use(express.json({ limit: "50kb" }));

app.use("/auth", authRoutes);
app.use("/classes", classRoutes);
app.use("/bookings", bookingRoutes);
app.use("/wallet", walletRoutes);

app.get("/health", (_req, res) => res.json({ ok: true }));

app.listen(Number(process.env.PORT ?? 4000));
