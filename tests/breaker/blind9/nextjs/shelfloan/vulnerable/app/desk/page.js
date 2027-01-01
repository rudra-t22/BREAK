import { query } from '#/lib/pool.js';
import { mustBeReader } from '#/lib/session.js';
import { addBook, markReturned } from '../actions/desk.js';

export default async function Desk() {
  await mustBeReader();
  const open = await query(
    `SELECT l.loan_id, l.due_on, b.title, r.display_name, r.email
       FROM loans l JOIN books b USING (book_id) JOIN readers r USING (reader_id)
      WHERE l.returned_on IS NULL ORDER BY l.due_on`,
  );
  return (
    <>
      <form action={addBook}>
        <input name="title" placeholder="Title" required />
        <input name="author" placeholder="Author" required />
        <input name="copies" type="number" min="1" max="50" defaultValue="1" />
        <button>Add</button>
      </form>
      {open.map((loan) => (
        <form key={loan.loan_id} action={markReturned}>
          {loan.title} with {loan.display_name} ({loan.email})
          <input type="hidden" name="loanId" value={loan.loan_id} />
          <button>Returned</button>
        </form>
      ))}
    </>
  );
}
