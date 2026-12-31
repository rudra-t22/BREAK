import type { Response } from "express";
import { supabase } from "./supabase";

export async function enrolment(courseId: string, learnerId: string) {
  const { data } = await supabase
    .from("enrolments")
    .select("role")
    .eq("course_id", courseId)
    .eq("learner_id", learnerId)
    .maybeSingle();
  return data as { role: "student" | "tutor" } | null;
}

export async function ensureEnrolled(res: Response, courseId: string): Promise<boolean> {
  const row = await enrolment(courseId, res.locals.learner.id);
  if (!row) {
    res.status(403).json({ error: "You are not on this course" });
    return false;
  }
  return true;
}

export async function ensureTutor(res: Response, courseId: string): Promise<boolean> {
  const row = await enrolment(courseId, res.locals.learner.id);
  if (row?.role !== "tutor") {
    res.status(403).json({ error: "Tutors only" });
    return false;
  }
  return true;
}
