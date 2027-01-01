import Link from 'next/link';
import { prisma } from '@/lib/prisma';
import { requireWriter } from '@/lib/writer';
import { saveDraft } from '../actions';
import TitleIdeas from '@/components/TitleIdeas';

export default async function Essays() {
  const writer = await requireWriter();
  const essays = await prisma.essay.findMany({ where: { writerId: writer.id }, orderBy: { createdAt: 'desc' } });

  return (
    <main>
      <p>{writer.credits} credits left</p>
      <ul>
        {essays.map((essay) => (
          <li key={essay.id}>
            <Link href={`/essays/${essay.id}`}>{essay.title}</Link>
          </li>
        ))}
      </ul>
      <form action={saveDraft}>
        <input name="title" required />
        <textarea name="text" required />
        <button>Save draft</button>
      </form>
      <TitleIdeas />
    </main>
  );
}
