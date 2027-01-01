import { notFound } from 'next/navigation';
import { prisma } from '@/lib/prisma';
import { requireWriter } from '@/lib/writer';
import FeedbackForm from '@/components/FeedbackForm';

export default async function EssayPage({ params }: { params: { essayId: string } }) {
  const writer = await requireWriter();
  const essay = await prisma.essay.findFirst({ where: { id: params.essayId, writerId: writer.id } });
  if (!essay) notFound();

  return (
    <main>
      <h1>{essay.title}</h1>
      <p style={{ whiteSpace: 'pre-wrap' }}>{essay.text}</p>
      <FeedbackForm essayId={essay.id} previous={essay.feedback ?? ''} />
    </main>
  );
}
