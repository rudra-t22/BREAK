import { createFileRoute } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { supabase } from "@/integrations/supabase/client";
import { createCheckout } from "@/lib/checkout.functions";

export const Route = createFileRoute("/courses/$courseId")({
  loader: async ({ params }) => {
    const { data } = await supabase.from("courses").select("*").eq("id", params.courseId).single();
    return data;
  },
  component: CoursePage,
});

function CoursePage() {
  const course = Route.useLoaderData();
  const checkout = useServerFn(createCheckout);

  async function buy() {
    const { url } = await checkout({
      data: { courseId: course.id, title: course.title, price: course.price },
    });
    window.location.href = url!;
  }

  return (
    <main>
      <h1>{course.title}</h1>
      <p>{course.description}</p>
      <button onClick={buy}>Enroll for €{course.price}</button>
    </main>
  );
}
