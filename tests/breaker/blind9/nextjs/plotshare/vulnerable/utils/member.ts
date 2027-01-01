import { redirect } from 'next/navigation';
import { supabaseForRequest } from './supabase/server';

export async function currentMember() {
  const { data } = await supabaseForRequest().auth.getUser();
  return data.user;
}

export async function memberOrLogin() {
  const user = await currentMember();
  if (!user) redirect('/login');
  return user;
}
