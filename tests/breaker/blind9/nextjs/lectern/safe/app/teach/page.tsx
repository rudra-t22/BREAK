import { notFound } from 'next/navigation';
import { prisma } from '@/data/prisma';
import { learnerId } from '@/data/learner';

export default async function Teach() {
  const me = await prisma.user.findUnique({ where: { id: await learnerId() } });
  if (me?.kind !== 'instructor') notFound();

  const submissions = await prisma.submission.findMany();
  return (
    <ul>
      {submissions.map((s) => (
        <li key={s.id}>
          {s.courseId}: {s.storedName}
        </li>
      ))}
    </ul>
  );
}
