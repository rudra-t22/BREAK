import { z } from "zod";

export const loginBody = z.object({ email: z.string().email(), password: z.string().min(1) });

export const proposalBody = z.object({
  title: z.string().min(5).max(150),
  abstract: z.string().max(4000),
  hours: z.number().positive().max(60),
  coIds: z.array(z.string()).max(12).default([]),
});

export const proposalPatch = proposalBody.partial().extend({
  status: z.enum(["draft", "submitted"]).optional(),
});

export const scoreBody = z.object({ score: z.number().int().min(1).max(10) });

export const allocationBody = z.object({
  proposalId: z.string(),
  telescopeId: z.string(),
  night: z.string().date(),
});

export const ingestBody = z.object({
  proposalId: z.string(),
  frameUrl: z.string().url(),
  exposureSeconds: z.number().positive(),
});
