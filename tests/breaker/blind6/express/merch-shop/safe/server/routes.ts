import type { Express, Request, Response, NextFunction } from "express";
import bcrypt from "bcryptjs";
import Stripe from "stripe";
import { eq, desc } from "drizzle-orm";
import { db } from "./db";
import { users, products, orders, credentialsSchema, checkoutSchema } from "../shared/schema";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

function requireAuth(req: Request, res: Response, next: NextFunction) {
  if (!(req.session as any).userId) return res.status(401).json({ message: "Please log in" });
  next();
}

async function requireAdmin(req: Request, res: Response, next: NextFunction) {
  const userId = (req.session as any).userId;
  if (!userId) return res.status(401).json({ message: "Please log in" });
  const [user] = await db.select().from(users).where(eq(users.id, userId));
  if (!user?.isAdmin) return res.status(403).json({ message: "Admins only" });
  next();
}

export function registerRoutes(app: Express) {
  app.post("/api/register", async (req, res) => {
    const parsed = credentialsSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ message: "Invalid input" });
    const passwordHash = await bcrypt.hash(parsed.data.password, 10);
    const [user] = await db.insert(users).values({ email: parsed.data.email, passwordHash }).returning();
    (req.session as any).userId = user.id;
    res.status(201).json({ id: user.id, email: user.email });
  });

  app.post("/api/login", async (req, res) => {
    const parsed = credentialsSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ message: "Invalid input" });
    const [user] = await db.select().from(users).where(eq(users.email, parsed.data.email));
    if (!user || !(await bcrypt.compare(parsed.data.password, user.passwordHash))) {
      return res.status(401).json({ message: "Wrong email or password" });
    }
    (req.session as any).userId = user.id;
    res.json({ id: user.id, email: user.email });
  });

  app.get("/api/products", async (_req, res) => {
    res.json(await db.select().from(products));
  });

  app.get("/api/products/:id", async (req, res) => {
    const [product] = await db.select().from(products).where(eq(products.id, Number(req.params.id)));
    if (!product) return res.status(404).json({ message: "Not found" });
    res.json(product);
  });

  app.post("/api/checkout", requireAuth, async (req, res) => {
    const parsed = checkoutSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ message: "Invalid cart" });

    let total = 0;
    for (const item of parsed.data.items) {
      const [product] = await db.select().from(products).where(eq(products.id, item.productId));
      if (!product) return res.status(400).json({ message: "Unknown product" });
      total += product.priceCents * item.quantity;
    }

    const intent = await stripe.paymentIntents.create({
      amount: total,
      currency: "usd",
    });
    await db.insert(orders).values({ userId: (req.session as any).userId, totalCents: Math.round(total) });
    res.json({ clientSecret: intent.client_secret });
  });

  app.get("/api/my-orders", requireAuth, async (req, res) => {
    const rows = await db
      .select()
      .from(orders)
      .where(eq(orders.userId, (req.session as any).userId))
      .orderBy(desc(orders.createdAt));
    res.json(rows);
  });

  app.get("/api/admin/orders", requireAdmin, async (_req, res) => {
    res.json(await db.select().from(orders).orderBy(desc(orders.createdAt)));
  });

  app.post("/api/admin/products", requireAdmin, async (req, res) => {
    const { name, description, priceCents } = req.body;
    if (typeof name !== "string" || !Number.isInteger(priceCents) || priceCents <= 0) {
      return res.status(400).json({ message: "Invalid product" });
    }
    const [product] = await db
      .insert(products)
      .values({ name, description: String(description ?? ""), priceCents })
      .returning();
    res.status(201).json(product);
  });
}
