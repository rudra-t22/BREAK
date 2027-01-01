import { FormEvent, useState } from 'react';
import { createAuthClient } from 'better-auth/react';

const authClient = createAuthClient();

export default function Join() {
  const [fields, setFields] = useState({ name: '', email: '', password: '' });
  const set = (key: keyof typeof fields) => (e: { target: { value: string } }) =>
    setFields({ ...fields, [key]: e.target.value });

  async function submit(e: FormEvent) {
    e.preventDefault();
    await authClient.signUp.email(fields);
    window.location.href = '/book';
  }

  return (
    <form onSubmit={submit}>
      <input placeholder="Name" onChange={set('name')} />
      <input type="email" onChange={set('email')} />
      <input type="password" onChange={set('password')} />
      <button>Join</button>
    </form>
  );
}
