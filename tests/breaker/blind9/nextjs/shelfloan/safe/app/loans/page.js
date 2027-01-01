import { query } from '#/lib/pool.js';
import { mustBeReader } from '#/lib/session.js';
import { renewLoan } from '../actions/loans.js';

export default async function Loans() {
  const reader = await mustBeReader();
  const loans = await query(
    `SELECT l.loan_id, l.due_on, b.title FROM loans l JOIN books b USING (book_id)
      WHERE l.reader_id = $1 AND l.returned_on IS NULL ORDER BY l.due_on`,
    [reader.reader_id],
  );
  return (
    <ul>
      {loans.map((loan) => (
        <li key={loan.loan_id}>
          {loan.title}, due {loan.due_on.toDateString()}
          <form action={renewLoan}>
            <input type="hidden" name="loanId" value={loan.loan_id} />
            <button>Renew</button>
          </form>
        </li>
      ))}
    </ul>
  );
}
