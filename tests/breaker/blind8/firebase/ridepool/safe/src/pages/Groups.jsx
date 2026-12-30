import { useState } from 'react';
import { addDoc, collection } from 'firebase/firestore';
import { auth, callFunction, db } from '../firebase';

function newJoinCode() {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export default function Groups() {
  const [name, setName] = useState('');
  const [code, setCode] = useState('');
  const [info, setInfo] = useState('');

  const createGroup = async () => {
    const joinCode = newJoinCode();
    await addDoc(collection(db, 'groups'), {
      name,
      joinCode,
      ownerId: auth.currentUser.uid,
      memberIds: [auth.currentUser.uid],
    });
    setInfo(`Share this code with your colleagues: ${joinCode}`);
  };

  const join = async () => {
    const group = await callFunction('joinGroup', { code });
    setInfo(`You are now in ${group.name}`);
  };

  return (
    <section>
      <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Group name" />
      <button onClick={createGroup}>Create group</button>
      <input value={code} onChange={(e) => setCode(e.target.value)} placeholder="Join code" />
      <button onClick={join}>Join</button>
      <p>{info}</p>
    </section>
  );
}
