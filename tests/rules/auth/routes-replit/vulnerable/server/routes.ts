import type { Express } from "express";
import { createServer, type Server } from "http";
import { insertUserSchema } from "@shared/schema";
import { isAuthenticated, setupAuth } from "./replitAuth";
import { storage } from "./storage";

export async function registerRoutes(app: Express): Promise<Server> {
  setupAuth(app);

  app.post("/api/register", async (req, res) => {
    const userData = insertUserSchema.parse(req.body);
    const user = await storage.createUser(userData);
    res.status(201).json({ id: user.id });
  });

  app.get("/api/admin/users", async (_req, res) => {
    res.json(await storage.getAllUsers());
  });

  app.delete("/api/admin/users/:id", isAuthenticated, async (req, res) => {
    await storage.deleteDocument(req.params.id);
    res.status(204).send();
  });

  app.get("/api/documents/:id", isAuthenticated, async (req, res) => {
    const document = await storage.getDocument(req.params.id);
    if (!document) {
      return res.status(404).json({ message: "Not found" });
    }
    res.json(document);
  });

  app.delete("/api/documents/:id", isAuthenticated, async (req, res) => {
    const { id } = req.params;
    await storage.deleteDocument(id);
    res.status(204).send();
  });

  app.delete("/api/todos/:id", async (req, res) => {
    await storage.deleteTodo(req.params.id);
    res.status(204).send();
  });

  return createServer(app);
}
