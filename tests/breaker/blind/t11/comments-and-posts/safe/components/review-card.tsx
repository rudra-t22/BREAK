import sanitizeHtml from "sanitize-html";

type Review = { id: string; text: string; rating: number };

export function ReviewCard({ review }: { review: Review }) {
  return (
    <div className="rounded border p-4">
      <span>{review.rating} / 5</span>
      <div
        dangerouslySetInnerHTML={{
          __html: sanitizeHtml(review.text, { allowedTags: ["b", "i", "em", "strong"] }),
        }}
      />
    </div>
  );
}
