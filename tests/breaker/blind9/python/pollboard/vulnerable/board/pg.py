import os

import psycopg
from psycopg.rows import dict_row


def query(sql, params=(), one=False):
    with psycopg.connect(os.environ["DATABASE_URL"], row_factory=dict_row) as conn:
        cur = conn.execute(sql, params)
        if cur.description is None:
            return cur.rowcount
        return cur.fetchone() if one else cur.fetchall()
