import type { GetServerSideProps } from 'next';
import { database } from '../server/database';
import { bookings } from '../server/tables';
import { sessionFrom } from '../server/guard';

type Row = { id: number; petName: string; visits: number; keyInstructions: string };

export const getServerSideProps: GetServerSideProps<{ rows: Row[] }> = async ({ req }) => {
  const current = await sessionFrom(req);
  if (current?.user.accountType !== 'sitter') return { notFound: true };
  const rows = await database.select().from(bookings);
  return { props: { rows } };
};

export default function Schedule({ rows }: { rows: Row[] }) {
  return (
    <ul>
      {rows.map((r) => (
        <li key={r.id}>
          {r.petName} x{r.visits}: {r.keyInstructions}
        </li>
      ))}
    </ul>
  );
}
