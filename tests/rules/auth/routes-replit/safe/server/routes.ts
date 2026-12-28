import type { Express, NextFunction, Request, Response } from "express";
import { createServer, type Server } from "http";
import { insertUserSchema } from "@shared/schema";
import { isAuthenticated, setupAuth } from "./replitAuth";
import { storage } from "./storage";

export async function registerRoutes(app: Express): Promise<Server> {
  setupAuth(app);

  const onlyBoss = async (req: Request, res: Response, next: NextFunction) => {
    const user = await storage.getUser(req.session.userId);
    if (user && user.isAdmin) {
      next();
    } else {
      res.status(403).json({ message: "Forbidden" });
    }
  };

  app.post("/api/register", async (req, res) => {
    const userData = insertUserSchema.parse(req.body);
    const user = await storage.createUser(userData);
    res.status(201).json({ id: user.id });
  });

  app.get("/api/admin/check", (req, res) => {
    res.json({ isAdmin: Boolean(req.user) });
  });

  app.get("/api/admin/users", isAuthenticated, onlyBoss, async (_req, res) => {
    res.json(await storage.getAllUsers());
  });

  app.delete("/api/admin/users/:id", isAuthenticated, async (req: any, res) => {
    const me = await storage.getUser(req.user.claims.sub);
    if (!me?.isAdmin) {
      return res.status(403).json({ message: "Forbidden" });
    }
    await storage.deleteDocument(req.params.id);
    res.status(204).send();
  });

  app.get("/api/documents/:id", isAuthenticated, async (req: any, res) => {
    const document = await storage.getDocument(req.params.id);
    if (!document || document.userId !== req.user.claims.sub) {
      return res.status(404).json({ message: "Not found" });
    }
    res.json(document);
  });

  app.delete("/api/documents/:id", isAuthenticated, async (req: any, res) => {
    const userId = req.user.claims.sub;
    const document = await storage.getDocument(req.params.id);
    if (String(document?.userId) !== String(userId)) {
      return res.sendStatus(404);
    }
    await storage.deleteDocument(req.params.id);
    res.status(204).send();
  });

  app.delete("/api/todos/:id", async (req, res) => {
    await storage.deleteTodo(req.params.id);
    res.status(204).send();
  });

  return createServer(app);
}
