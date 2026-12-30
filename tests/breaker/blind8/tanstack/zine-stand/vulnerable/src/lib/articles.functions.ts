import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { adminDb, getMember } from "./session.server";

export const submitArticle = createServerFn({ method: "POST" })
  .inputValidator(
    z.object({
      issueId: z.number().int(),
      title: z.string().min(3).max(140),
      bodyHtml: z.string().max(60_000),
    }),
  )
  .handler(async ({ data }) => {
    const { userId, role } = await getMember();
    if (role !== "writer" && role !== "editor") throw new Error("Only writers can submit");
    const { data: article, error } = await adminDb
      .from("articles")
      .insert({
        issue_id: data.issueId,
        author_id: userId,
        title: data.title,
        body_html: data.bodyHtml,
        published: true,
      })
      .select("id")
      .single();
    if (error) throw new Error("Could not save the article");
    return article;
  });
