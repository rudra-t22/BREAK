import { isValidObjectId } from "mongoose";
import { notFound, redirect } from "next/navigation";
import { revalidatePath } from "next/cache";
import { auth } from "@/auth";
import { CommentBody } from "@/components/CommentBody";
import { Comment, connect, Episode } from "@/lib/models";

export default async function EpisodePage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!isValidObjectId(id)) notFound();
  await connect();
  const episode = await Episode.findById(id).lean<any>();
  if (!episode) notFound();
  const comments = await Comment.find({ episodeId: id }).sort({ createdAt: -1 }).limit(100).lean<any[]>();

  async function addComment(formData: FormData) {
    "use server";
    const session = await auth();
    if (!session?.user) redirect("/api/auth/signin");
    await connect();
    await Comment.create({
      episodeId: id,
      authorName: session.user.name ?? "Reader",
      text: String(formData.get("text") ?? ""),
    });
    revalidatePath(`/episodes/${id}`);
  }

  return (
    <main>
      <h1>{episode.number}. {episode.title}</h1>
      {episode.pages.map((src: string) => <img key={src} src={src} alt="" />)}
      <section>
        {comments.map((c) => (
          <div key={String(c._id)}>
            <b>{c.authorName}</b>
            <CommentBody text={c.text} />
          </div>
        ))}
        <form action={addComment}>
          <textarea name="text" placeholder="Markdown works here" />
          <button>Post</button>
        </form>
      </section>
    </main>
  );
}
