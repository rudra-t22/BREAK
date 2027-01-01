import { notFound } from 'next/navigation';
import { memberOrLogin } from './member';
import { serviceDb } from './supabase/service';

export async function coordinatorOnly() {
  const user = await memberOrLogin();
  const { data } = await serviceDb().from('members').select('role').eq('id', user.id).single();
  if (data?.role !== 'coordinator') notFound();
  return user;
}
