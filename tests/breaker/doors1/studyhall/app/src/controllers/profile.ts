import type { Request, Response } from "express";
import { z } from "zod";
import { supabase } from "../lib/supabase";

export async function progress(_req: Request, res: Response) {
  const { data } = await supabase
    .from("submissions")
    .select("course_id,score")
    .eq("learner_id", res.locals.learner.id);
  res.json(data);
}

export async function saveNote(req: Request, res: Response) {
  const { text } = z.object({ text: z.string().max(2000) }).parse(req.body);
  await supabase.from("notes").upsert({ learner_id: res.locals.learner.id, text });
  res.status(204).end();
}

export async function publishCourse(req: Request, res: Response) {
  await supabase.from("courses").update({ published: true }).eq("id", req.params.courseId);
  res.status(204).end();
}

export async function banLearner(req: Request, res: Response) {
  await supabase.auth.admin.updateUserById(req.params.learnerId, { ban_duration: "720h" });
  res.status(204).end();
}
