type Review = { id: string; text: string; rating: number };

function createMarkup(html: string) {
  return { __html: html };
}

export function ReviewCard({ review }: { review: Review }) {
  return (
    <div className="rounded border p-4">
      <span>{review.rating} / 5</span>
      <div dangerouslySetInnerHTML={createMarkup(review.text)} />
    </div>
  );
}
