import { createClient } from "@libsql/client";

export const db = createClient({
  url: process.env.DB_URL || "file:contest.db",
  authToken: process.env.DB_TOKEN,
});

export async function first(sql, args) {
  const result = await db.execute({ sql, args });
  return result.rows[0];
}
