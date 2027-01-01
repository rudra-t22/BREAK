'use server';

import { revalidatePath } from 'next/cache';
import { auth } from '@/auth';
import { prisma } from '@/data/prisma';
import { learnerId } from '@/data/learner';

export async function redeemCoupon(form: FormData) {
  const userId = await learnerId();
  const courseId = String(form.get('courseId'));
  const coupon = await prisma.coupon.findFirst({ where: { code: String(form.get('code')), courseId } });
  if (!coupon) return;

  await prisma.$transaction(async (tx) => {
    const already = await tx.enrollment.findUnique({ where: { userId_courseId: { userId, courseId } } });
    if (already) return;
    const claimed = await tx.coupon.updateMany({
      where: { code: coupon.code, uses: { lt: coupon.maxUses } },
      data: { uses: { increment: 1 } },
    });
    if (claimed.count === 0) return;
    await tx.enrollment.create({ data: { userId, courseId, couponCode: coupon.code } });
  });
  revalidatePath('/courses');
}

export async function postComment(form: FormData) {
  const session = await auth();
  if (!session?.user) return;
  await prisma.comment.create({
    data: {
      courseId: String(form.get('courseId')),
      authorName: session.user.name ?? 'Learner',
      markdown: String(form.get('markdown')).slice(0, 4000),
    },
  });
  revalidatePath('/courses');
}
