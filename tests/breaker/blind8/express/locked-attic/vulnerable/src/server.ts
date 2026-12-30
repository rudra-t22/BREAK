import express from "express";
import cookieSession from "cookie-session";
import { env } from "./env";
import { accounts } from "./accounts";
import { bookings } from "./bookings";
import { rooms } from "./rooms";

const app = express();
app.use(express.json());
app.use(cookieSession({ name: "attic", keys: [env.COOKIE_KEY], httpOnly: true, sameSite: "lax", maxAge: 6048e5 }));

app.use("/accounts", accounts);
app.use("/rooms", rooms);
app.use("/bookings", bookings);

app.listen(env.PORT, () => console.log(`The attic is open on ${env.PORT}`));
