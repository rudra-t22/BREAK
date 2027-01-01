import { notFound } from 'next/navigation';
import { marked } from 'marked';
import DOMPurify from 'isomorphic-dompurify';
import { prisma } from '@/data/prisma';
import { redeemCoupon, postComment } from './actions';

export default async function CoursePage({ params }: { params: { slug: string } }) {
  const course = await prisma.course.findUnique({
    where: { slug: params.slug },
    include: { comments: { orderBy: { postedAt: 'asc' } } },
  });
  if (!course) notFound();

  return (
    <main>
      <h1>{course.title}</h1>
      <p>{course.summary}</p>
      <form action={redeemCoupon}>
        <input type="hidden" name="courseId" value={course.id} />
        <input name="code" placeholder="Coupon for free access" />
        <button>Redeem</button>
      </form>
      <form action={`/api/courses/${course.id}/homework`} method="post" encType="multipart/form-data">
        <input type="file" name="homework" />
        <button>Hand in</button>
      </form>
      <h2>Discussion</h2>
      {course.comments.map((c) => (
        <article key={c.id}>
          <strong>{c.authorName}</strong>
          <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(marked.parse(c.markdown) as string) }} />
        </article>
      ))}
      <form action={postComment}>
        <input type="hidden" name="courseId" value={course.id} />
        <textarea name="markdown" required />
        <button>Post</button>
      </form>
    </main>
  );
}
