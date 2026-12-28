const { Pool } = require('pg');

const pool = new Pool({ connectionString: process.env.DATABASE_URL });

module.exports = {
  many: async (text, params) => (await pool.query(text, params)).rows,
  one: async (text, params) => (await pool.query(text, params)).rows[0],
};
