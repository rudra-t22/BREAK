import { redirect } from 'next/navigation';
import { prisma } from '@/lib/prisma';
import { requireWriter } from '@/lib/writer';

export default async function Classroom() {
  const writer = await requireWriter();
  if (writer.role !== 'teacher') redirect('/essays');

  const students = await prisma.writer.findMany({
    where: { school: writer.school, role: 'student' },
    include: { essays: true },
  });

  return (
    <ul>
      {students.map((s) => (
        <li key={s.id}>
          {s.nickname}: {s.essays.length} essays
        </li>
      ))}
    </ul>
  );
}
