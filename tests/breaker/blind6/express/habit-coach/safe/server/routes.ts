import type { Express, Request, Response, NextFunction } from "express";
import bcrypt from "bcryptjs";
import OpenAI from "openai";
import { storage } from "./storage";
import { insertUserSchema, insertHabitSchema } from "../shared/schema";

const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });

function requireAuth(req: Request, res: Response, next: NextFunction) {
  if (!(req.session as any).userId) return res.sendStatus(401);
  next();
}

async function requireAdmin(req: Request, res: Response, next: NextFunction) {
  const user = await storage.getUser((req.session as any).userId ?? 0);
  if (user?.role !== "admin") return res.sendStatus(403);
  next();
}

export function registerRoutes(app: Express) {
  app.get("/api/admin/users", requireAdmin, async (_req, res) => {
    res.json(await storage.listUsers());
  });

  app.post("/api/register", async (req, res) => {
    const parsed = insertUserSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json(parsed.error);
    if (await storage.getUserByUsername(parsed.data.username)) {
      return res.status(409).json({ message: "Username taken" });
    }
    const password = await bcrypt.hash(parsed.data.password, 10);
    const user = await storage.createUser({ username: parsed.data.username, password });
    (req.session as any).userId = user.id;
    res.status(201).json({ id: user.id, username: user.username });
  });

  app.post("/api/login", async (req, res) => {
    const user = await storage.getUserByUsername(String(req.body.username));
    if (!user || !(await bcrypt.compare(String(req.body.password), user.password))) {
      return res.status(401).json({ message: "Invalid credentials" });
    }
    (req.session as any).userId = user.id;
    res.json({ id: user.id, username: user.username });
  });

  app.get("/api/habits", requireAuth, async (req, res) => {
    res.json(await storage.getHabits((req.session as any).userId));
  });

  app.post("/api/habits", requireAuth, async (req, res) => {
    const parsed = insertHabitSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json(parsed.error);
    res.status(201).json(await storage.createHabit((req.session as any).userId, parsed.data.title));
  });

  app.get("/api/habits/:id", requireAuth, async (req, res) => {
    const habit = await storage.getHabit(Number(req.params.id));
    if (!habit || habit.userId !== (req.session as any).userId) return res.sendStatus(404);
    res.json(habit);
  });

  app.delete("/api/habits/:id", requireAuth, async (req, res) => {
    const habit = await storage.getHabit(Number(req.params.id));
    if (!habit || habit.userId !== (req.session as any).userId) return res.sendStatus(404);
    await storage.deleteHabit(habit.id);
    res.sendStatus(204);
  });

  app.post("/api/coach", requireAuth, async (req, res) => {
    const { goal, question } = req.body;
    const completion = await openai.chat.completions.create({
      model: "gpt-4o-mini",
      messages: [
        { role: "system", content: "You are a friendly habit coach. Keep answers short." },
        { role: "user", content: `My goal is: ${goal}\n\n${question}` },
      ],
    });
    res.json({ answer: completion.choices[0].message.content });
  });
}
