import { useState } from 'react';
import { auth, callFunction } from '../firebase';

export default function Onboarding({ onDone }) {
  const [displayName, setDisplayName] = useState('');
  const [role, setRole] = useState('rider');

  const submit = async (event) => {
    event.preventDefault();
    await callFunction('setupAccount', { displayName, role });
    await auth.currentUser.getIdToken(true);
    onDone();
  };

  return (
    <form onSubmit={submit}>
      <input value={displayName} onChange={(e) => setDisplayName(e.target.value)} required />
      <select value={role} onChange={(e) => setRole(e.target.value)}>
        <option value="rider">I look for rides</option>
        <option value="driver">I offer rides</option>
      </select>
      <button>Start</button>
    </form>
  );
}
