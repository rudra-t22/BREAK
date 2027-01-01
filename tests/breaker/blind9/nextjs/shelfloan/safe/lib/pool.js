import pg from 'pg';

export const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });

export async function query(text, values) {
  const result = await pool.query(text, values);
  return result.rows;
}
