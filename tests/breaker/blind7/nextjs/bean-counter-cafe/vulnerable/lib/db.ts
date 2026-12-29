import mysql, { type ResultSetHeader, type RowDataPacket } from "mysql2/promise";

const pool = mysql.createPool(process.env.MYSQL_URL!);

export async function select<T>(sql: string, params: (string | number)[] = []) {
  const [rows] = await pool.execute<RowDataPacket[]>(sql, params);
  return rows as T[];
}

export async function run(sql: string, params: (string | number)[] = []) {
  const [result] = await pool.execute<ResultSetHeader>(sql, params);
  return result;
}
