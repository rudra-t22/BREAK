import bcrypt from "bcryptjs";
import { Router } from "express";
import { z } from "zod";
import { one } from "../db";
import { issueSession, type AuthedRequest, type Role } from "../security/session";

const router = Router();
const credentials = z.object({ email: z.string().email(), password: z.string().min(8) });

interface UserRow {
  id: number;
  password_hash: string;
  role: Role;
  depot_id: number | null;
}

router.post("/signup", async (req, res) => {
  const { email, password } = credentials.parse(req.body);
  const taken = await one("select 1 from users where email = $1", [email]);
  if (taken) return res.status(409).json({ message: "Email in use" });
  const hash = await bcrypt.hash(password, 12);
  const user = await one<UserRow>(
    "insert into users (email, password_hash, role) values ($1, $2, 'shipper') returning *",
    [email, hash],
  );
  res.status(201).json({ token: issueSession({ userId: user!.id, role: "shipper", depotId: null }) });
});

router.post("/login", async (req, res) => {
  const { email, password } = credentials.parse(req.body);
  const user = await one<UserRow>("select * from users where email = $1", [email]);
  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    return res.status(401).json({ message: "Wrong email or password" });
  }
  res.json({
    token: issueSession({ userId: user.id, role: user.role, depotId: user.depot_id }),
  });
});

router.get("/whoami", (req: AuthedRequest, res) => {
  res.json(req.session);
});

export default router;
