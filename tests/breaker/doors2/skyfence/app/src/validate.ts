import { z } from "zod";

export const zoneBody = z.object({
  name: z.string().min(2),
  ceilingMetres: z.number().int().positive().max(120),
});

export const closureBody = z.object({
  until: z.string().datetime().nullable(),
});

export const flightBody = z.object({
  zoneId: z.string(),
  startsAt: z.string().datetime(),
  minutes: z.number().int().min(5).max(240),
});

export const droneBody = z.object({
  serial: z.string().min(4),
  model: z.string(),
  grams: z.number().positive(),
});

export const noticeBody = z.object({
  zoneId: z.string(),
  text: z.string().max(500),
});
