import { useEffect, useState } from "react";
import DOMPurify from "dompurify";
import { supabase } from "../integrations/supabase/client";

export default function Reviews() {
  const [reviews, setReviews] = useState<any[]>([]);

  useEffect(() => {
    supabase.from("reviews").select("*").then(({ data }) => setReviews(data ?? []));
  }, []);

  return (
    <section>
      <h1 dangerouslySetInnerHTML={{ __html: "Loved by our <em>clients</em>" }} />
      {reviews.map((review) => (
        <blockquote key={review.id}>
          <p dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(review.comment.replace(/\n/g, "<br />")) }} />
          <cite>{review.author_name}</cite>
        </blockquote>
      ))}
    </section>
  );
}
