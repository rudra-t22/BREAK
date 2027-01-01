import { notFound } from 'next/navigation';
import { mustBeReader } from './session.js';

export async function atTheDesk() {
  const reader = await mustBeReader();
  if (!reader.is_librarian) notFound();
  return reader;
}
