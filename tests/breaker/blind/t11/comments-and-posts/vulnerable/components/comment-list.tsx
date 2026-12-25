type Comment = { id: string; author: string; body: string };

export function CommentList({ comments }: { comments: Comment[] }) {
  return (
    <ul>
      {comments.map((comment) => (
        <li key={comment.id}>
          <b>{comment.author}</b>
          <p dangerouslySetInnerHTML={{ __html: comment.body.replace(/\n/g, "<br />") }} />
        </li>
      ))}
    </ul>
  );
}
