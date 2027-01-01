const { Pool } = require("pg");

const pool = new Pool({ connectionString: process.env.DATABASE_URL });

const runQuery = (text, params) => pool.query(text, params).then((result) => result.rows);

module.exports = { pool, runQuery };
