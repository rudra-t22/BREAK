import { Pool } from "pg";

export const pool = new Pool({ connectionString: process.env.DATABASE_URL });

export async function one<T = any>(text: string, values: unknown[] = []): Promise<T | undefined> {
  const res = await pool.query(text, values);
  return res.rows[0];
}
