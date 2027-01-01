import { mkdir, writeFile } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { auth } from '@/auth';
import { prisma } from '@/data/prisma';

export async function POST(request: Request, { params }: { params: { courseId: string } }) {
  const session = await auth();
  if (!session?.user?.id) return new Response(null, { status: 401 });

  const enrolled = await prisma.enrollment.findUnique({
    where: { userId_courseId: { userId: session.user.id, courseId: params.courseId } },
  });
  if (!enrolled) return new Response('Not enrolled', { status: 403 });

  const upload = (await request.formData()).get('homework') as File;
  const storedName = `${randomUUID()}${path.extname(upload.name)}`;
  const directory = path.join(process.cwd(), 'storage', 'homework');
  await mkdir(directory, { recursive: true });
  await writeFile(path.join(directory, storedName), new Uint8Array(await upload.arrayBuffer()));

  await prisma.submission.create({
    data: { userId: session.user.id, courseId: params.courseId, storedName },
  });
  return new Response('Received', { status: 201 });
}
