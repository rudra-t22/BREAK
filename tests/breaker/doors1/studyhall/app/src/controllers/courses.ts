import type { Request, Response } from "express";
import { z } from "zod";
import { ensureEnrolled, ensureTutor } from "../lib/access";
import { rank, standings, type Submission } from "../lib/scoring";
import { supabase } from "../lib/supabase";

const lessonInput = z.object({ title: z.string().min(1), content: z.string() });

export async function catalogue(_req: Request, res: Response) {
  const { data } = await supabase.from("courses").select("id,title,summary").eq("published", true);
  res.json(data);
}

export async function overview(req: Request, res: Response) {
  const { data: course } = await supabase
    .from("courses")
    .select("*")
    .eq("id", req.params.courseId)
    .maybeSingle();
  if (!course) return res.status(404).json({ error: "No such course" });
  const learner = res.locals.learner;
  res.json({ ...course, personalised: Boolean(learner) });
}

export async function enrol(req: Request, res: Response) {
  const { error } = await supabase
    .from("enrolments")
    .insert({ course_id: req.params.courseId, learner_id: res.locals.learner.id, role: "student" });
  if (error) return res.status(409).json({ error: "Already enrolled" });
  res.status(201).end();
}

export async function lessons(req: Request, res: Response) {
  if (!(await ensureEnrolled(res, req.params.courseId))) return;
  const { data } = await supabase.from("lessons").select("*").eq("course_id", req.params.courseId);
  res.json(data);
}

export async function addLesson(req: Request, res: Response) {
  if (!(await ensureTutor(res, req.params.courseId))) return;
  const body = lessonInput.parse(req.body);
  const { data } = await supabase
    .from("lessons")
    .insert({ ...body, course_id: req.params.courseId })
    .select()
    .single();
  res.status(201).json(data);
}

export async function removeLesson(req: Request, res: Response) {
  ensureTutor(res, req.params.courseId);
  await supabase.from("lessons").delete().eq("id", req.params.lessonId);
  if (!res.headersSent) res.status(204).end();
}

export async function gradebook(req: Request, res: Response) {
  const { data } = await supabase
    .from("submissions")
    .select("learner_id,score,lesson_id")
    .eq("course_id", req.params.courseId);
  res.json(rank(standings((data ?? []) as Submission[])));
}

export async function submit(req: Request, res: Response) {
  if (!(await ensureEnrolled(res, req.params.courseId))) return;
  const { answer } = z.object({ answer: z.string().max(5000) }).parse(req.body);
  await supabase.from("submissions").insert({
    course_id: req.params.courseId,
    lesson_id: req.params.lessonId,
    learner_id: res.locals.learner.id,
    answer,
  });
  res.status(201).end();
}
