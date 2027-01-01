import mysql from 'mysql2/promise';

const pool = mysql.createPool({ uri: process.env.MYSQL_URL, connectionLimit: 5 });

export async function run(sql, params = []) {
  const [result] = await pool.execute(sql, params);
  return result;
}
