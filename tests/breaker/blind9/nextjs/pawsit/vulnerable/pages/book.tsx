import { FormEvent } from 'react';
import type { GetServerSideProps } from 'next';
import { sessionFrom } from '../server/guard';

export const getServerSideProps: GetServerSideProps = async ({ req }) => {
  const current = await sessionFrom(req);
  if (!current) return { redirect: { destination: '/join', permanent: false } };
  return { props: {} };
};

export default function Book() {
  async function send(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const data = Object.fromEntries(new FormData(e.currentTarget));
    const res = await fetch('/api/bookings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    });
    const booking = await res.json();
    if (res.ok) window.location.href = `/bookings/${booking.id}`;
  }

  return (
    <form onSubmit={send}>
      <input name="petName" placeholder="Pet name" required />
      <input name="visits" type="number" min={1} max={30} defaultValue={1} />
      <textarea name="keyInstructions" placeholder="Where is the key?" />
      <button>Request</button>
    </form>
  );
}
