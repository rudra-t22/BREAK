import { createServerFn } from "@tanstack/react-start";
import { supabaseAdmin, withUser } from "@/integrations/supabase/server";

const MAX_PHOTO_BYTES = 8 * 1024 * 1024;
const PHOTO_TYPES = ["image/jpeg", "image/png", "image/webp"];

export const uploadHomework = createServerFn({ method: "POST" })
  .middleware([withUser])
  .inputValidator((form: unknown) => {
    if (!(form instanceof FormData)) throw new Error("Expected a form");
    const lessonId = form.get("lessonId");
    const photo = form.get("photo");
    if (typeof lessonId !== "string" || !(photo instanceof File)) throw new Error("Missing fields");
    if (!PHOTO_TYPES.includes(photo.type)) throw new Error("Only JPG, PNG or WebP photos");
    if (photo.size > MAX_PHOTO_BYTES) throw new Error("The photo is larger than 8 MB");
    return { lessonId, photo };
  })
  .handler(async ({ data, context }) => {
    const { data: lesson } = await supabaseAdmin
      .from("lessons")
      .select("id, courses!inner(enrollments!inner(student_id))")
      .eq("id", data.lessonId)
      .eq("courses.enrollments.student_id", context.user.id)
      .maybeSingle();
    if (!lesson) throw new Error("You are not enrolled in this course");

    const path = `${context.user.id}/${lesson.id}/${crypto.randomUUID()}`;
    const { error } = await supabaseAdmin.storage.from("homework").upload(path, data.photo, {
      contentType: data.photo.type,
    });
    if (error) throw new Error("Upload failed");

    await supabaseAdmin.from("homework").insert({ lesson_id: lesson.id, student_id: context.user.id, path });
    return { path };
  });
