import { query } from '#/lib/pool.js';
import { borrowBook } from './actions/loans.js';

export const dynamic = 'force-dynamic';

export default async function Catalogue() {
  const books = await query('SELECT book_id, title, author, copies_free FROM books ORDER BY title');
  return (
    <ul>
      {books.map((book) => (
        <li key={book.book_id}>
          {book.title} by {book.author} ({book.copies_free} free)
          <form action={borrowBook}>
            <input type="hidden" name="bookId" value={book.book_id} />
            <button disabled={book.copies_free === 0}>Borrow</button>
          </form>
        </li>
      ))}
    </ul>
  );
}
