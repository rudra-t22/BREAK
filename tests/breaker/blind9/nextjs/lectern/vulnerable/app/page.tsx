import Link from 'next/link';
import { prisma } from '@/data/prisma';

export const revalidate = 60;

export default async function Courses() {
  const courses = await prisma.course.findMany({ orderBy: { title: 'asc' } });
  return (
    <ul>
      {courses.map((c) => (
        <li key={c.id}>
          <Link href={`/courses/${c.slug}`}>{c.title}</Link>
        </li>
      ))}
    </ul>
  );
}
