import { notFound } from "next/navigation";
import { createClient } from "@/utils/supabase/server";
import BuyButton from "./BuyButton";

export default async function CoursePage({ params }: { params: Promise<{ slug: string }> }) {
  const { slug } = await params;
  const supabase = await createClient();
  const { data: course } = await supabase.from("courses").select("id, title, price_cents").eq("slug", slug).maybeSingle();
  if (!course) notFound();

  const { data: enrollment } = await supabase.from("enrollments").select("status").eq("course_id", course.id).maybeSingle();

  return (
    <main>
      <h1>{course.title}</h1>
      {enrollment?.status === "paid" ? (
        <p>You are enrolled. Have fun!</p>
      ) : (
        <BuyButton courseId={course.id} title={course.title} price={course.price_cents} />
      )}
    </main>
  );
}
