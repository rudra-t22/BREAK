import { Pool } from "pg";

const pool = new Pool({ connectionString: process.env.DATABASE_URL });

export async function listItems(warehouseId: number) {
  const { rows } = await pool.query("select id, name from items where warehouse_id = $1", [warehouseId]);
  return rows;
}
