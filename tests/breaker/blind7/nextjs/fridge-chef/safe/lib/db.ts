import { Pool } from "pg";

export const pool = new Pool({ connectionString: process.env.DATABASE_URL, max: 5 });

export async function one<T>(text: string, values: unknown[] = []): Promise<T | undefined> {
  const { rows } = await pool.query(text, values);
  return rows[0] as T | undefined;
}
