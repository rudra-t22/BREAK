import { createClient, createServiceClient } from "@/utils/supabase/server";

export async function POST(request: Request) {
  const supabase = await createClient();
  const { data } = await supabase.auth.getUser();
  if (!data.user) return Response.json({ error: "Log in first" }, { status: 401 });

  const { courseId } = await request.json();
  const service = createServiceClient();
  const { error } = await service.from("enrollments").upsert({ course_id: courseId, student_id: data.user.id, status: "paid" });

  if (error) return Response.json({ error: "Could not enroll" }, { status: 400 });
  return Response.json({ enrolled: true });
}
