import { useState } from 'react';
import { useRouter } from 'next/router';

async function post(url, body) {
  return fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
}

export default function Door() {
  const router = useRouter();
  const [email, setEmail] = useState('');
  const [name, setName] = useState('');
  const [code, setCode] = useState('');

  async function join() {
    await post('/api/join', { email, fullName: name });
    await post('/api/code/send', { email });
  }

  async function enter() {
    const res = await post('/api/code/check', { email, code });
    if (res.ok) router.push('/dashboard');
  }

  return (
    <main>
      <input value={email} onChange={(e) => setEmail(e.target.value)} placeholder="Email" />
      <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Full name" />
      <button onClick={join}>Join</button>
      <button onClick={() => post('/api/code/send', { email })}>Send me a code</button>
      <input value={code} onChange={(e) => setCode(e.target.value)} placeholder="Code" />
      <button onClick={enter}>Enter</button>
    </main>
  );
}
