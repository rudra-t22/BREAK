import { useState, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { supabase } from '../lib/supabase';

export function Signup() {
  const navigate = useNavigate();
  const [role, setRole] = useState<'driver' | 'host'>('driver');
  const [error, setError] = useState('');

  async function onSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    const { error } = await supabase.auth.signUp({
      email: String(form.get('email')),
      password: String(form.get('password')),
      options: { data: { full_name: form.get('name'), role } },
    });
    if (error) setError(error.message);
    else navigate('/');
  }

  return (
    <form onSubmit={onSubmit}>
      <input name="name" placeholder="Your name" required />
      <input name="email" type="email" required />
      <input name="password" type="password" minLength={10} required />
      <label><input type="radio" checked={role === 'driver'} onChange={() => setRole('driver')} /> I need a spot</label>
      <label><input type="radio" checked={role === 'host'} onChange={() => setRole('host')} /> I have a driveway</label>
      {error && <p role="alert">{error}</p>}
      <button>Create account</button>
    </form>
  );
}
