'use server';

import { revalidatePath } from 'next/cache';
import { pool, query } from '#/lib/pool.js';
import { mustBeReader } from '#/lib/session.js';

export async function borrowBook(formData) {
  const reader = await mustBeReader();
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const taken = await client.query(
      'UPDATE books SET copies_free = copies_free - 1 WHERE book_id = $1 AND copies_free > 0 RETURNING book_id',
      [Number(formData.get('bookId'))],
    );
    if (taken.rowCount) {
      await client.query('INSERT INTO loans (book_id, reader_id, due_on) VALUES ($1, $2, current_date + 21)', [
        taken.rows[0].book_id,
        reader.reader_id,
      ]);
    }
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
  revalidatePath('/');
}

export async function renewLoan(formData) {
  const reader = await mustBeReader();
  const loanId = Number(formData.get('loanId'));
  await query(
    `UPDATE loans SET due_on = due_on + 14, renewals = renewals + 1
      WHERE loan_id = $1 AND reader_id = $2 AND renewals < 2 AND returned_on IS NULL`,
    [loanId, reader.reader_id],
  );
  revalidatePath('/loans');
}
