'use server';

import { revalidatePath } from 'next/cache';
import { query } from '#/lib/pool.js';
import { mustBeReader } from '#/lib/session.js';

export async function addBook(formData) {
  await mustBeReader();
  const copies = Number(formData.get('copies'));
  if (!Number.isInteger(copies) || copies < 1 || copies > 50) return;
  await query('INSERT INTO books (title, author, copies_free) VALUES ($1, $2, $3)', [
    formData.get('title'),
    formData.get('author'),
    copies,
  ]);
  revalidatePath('/');
}

export async function markReturned(formData) {
  await mustBeReader();
  const closed = await query(
    'UPDATE loans SET returned_on = current_date WHERE loan_id = $1 AND returned_on IS NULL RETURNING book_id',
    [Number(formData.get('loanId'))],
  );
  if (closed.length) {
    await query('UPDATE books SET copies_free = copies_free + 1 WHERE book_id = $1', [closed[0].book_id]);
  }
  revalidatePath('/desk');
}
