import { useState } from 'react';
import { memberFrom } from '../helpers/auth';

export async function getServerSideProps({ req }) {
  const member = await memberFrom(req);
  if (!member) return { redirect: { destination: '/', permanent: false } };
  return { props: { member } };
}

export default function Dashboard({ member }) {
  const [count, setCount] = useState(1);

  async function buy() {
    await fetch('/api/passes', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ count }),
    });
    location.reload();
  }

  return (
    <main>
      <h1>{member.full_name}</h1>
      <p>Balance ${(member.balance_cents / 100).toFixed(2)}</p>
      <p>Guest passes: {member.guest_passes}</p>
      <input type="number" min="1" value={count} onChange={(e) => setCount(e.target.value)} />
      <button onClick={buy}>Buy passes</button>
    </main>
  );
}
