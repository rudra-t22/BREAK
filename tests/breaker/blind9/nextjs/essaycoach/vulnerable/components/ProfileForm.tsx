'use client';

import { useState } from 'react';
import { updateProfile } from '@/app/actions';

export default function ProfileForm({ nickname, goal }: { nickname: string; goal: string }) {
  const [values, setValues] = useState({ nickname, goal });

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        updateProfile(values);
      }}
    >
      <input value={values.nickname} onChange={(e) => setValues({ ...values, nickname: e.target.value })} />
      <input value={values.goal} onChange={(e) => setValues({ ...values, goal: e.target.value })} />
      <button>Save</button>
    </form>
  );
}
