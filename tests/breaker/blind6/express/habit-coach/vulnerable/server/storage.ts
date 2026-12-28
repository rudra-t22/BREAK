import { neon } from "@neondatabase/serverless";
import { drizzle } from "drizzle-orm/neon-http";
import { eq } from "drizzle-orm";
import { users, habits, type InsertUser } from "../shared/schema";

const db = drizzle(neon(process.env.DATABASE_URL!));

export const storage = {
  async getUserByUsername(username: string) {
    const [user] = await db.select().from(users).where(eq(users.username, username));
    return user;
  },
  async getUser(id: number) {
    const [user] = await db.select().from(users).where(eq(users.id, id));
    return user;
  },
  async listUsers() {
    return db.select({ id: users.id, username: users.username, role: users.role }).from(users);
  },
  async createUser(data: InsertUser) {
    const [user] = await db.insert(users).values(data).returning();
    return user;
  },
  async getHabits(userId: number) {
    return db.select().from(habits).where(eq(habits.userId, userId));
  },
  async getHabit(id: number) {
    const [habit] = await db.select().from(habits).where(eq(habits.id, id));
    return habit;
  },
  async createHabit(userId: number, title: string) {
    const [habit] = await db.insert(habits).values({ userId, title }).returning();
    return habit;
  },
  async deleteHabit(id: number) {
    await db.delete(habits).where(eq(habits.id, id));
  },
};
