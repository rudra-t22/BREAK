import { Pool } from "pg";
import { config } from "./config";

export const pool = new Pool({ connectionString: config.databaseUrl });

export async function one<T>(sql: string, values: unknown[] = []): Promise<T | undefined> {
  const result = await pool.query(sql, values);
  return result.rows[0] as T | undefined;
}

export async function many<T>(sql: string, values: unknown[] = []): Promise<T[]> {
  const result = await pool.query(sql, values);
  return result.rows as T[];
}
