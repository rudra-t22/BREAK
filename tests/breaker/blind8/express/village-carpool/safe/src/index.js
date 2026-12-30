import express from "express";
import cors from "cors";
import mongoose from "mongoose";
import { config } from "./config.js";
import authRoutes from "./routes/auth.js";
import rideRoutes from "./routes/rides.js";
import walletRoutes from "./routes/wallet.js";
import coordinatorRoutes from "./routes/coordinator.js";

const app = express();
app.use(cors({ origin: config.webOrigin }));
app.use(express.json({ limit: "50kb" }));

app.use("/auth", authRoutes);
app.use("/rides", rideRoutes);
app.use("/wallet", walletRoutes);
app.use("/coordinator", coordinatorRoutes);

app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: "Something went wrong" });
});

await mongoose.connect(config.mongoUrl);
app.listen(config.port, () => console.log(`Carpool API on ${config.port}`));
