import { prisma } from "../db";
import { HttpError } from "../errors";

export async function assertMember(crewId: string, userId: string) {
  const row = await prisma.membership.findFirst({ where: { crewId, userId } });
  if (!row) throw new HttpError(404, "Not found");
  return row;
}

export async function getTaskFor(taskId: string, userId: string) {
  const task = await prisma.task.findUnique({ where: { id: taskId } });
  if (!task) throw new HttpError(404, "Task not found");
  await assertMember(task.crewId, userId);
  return task;
}

export async function completeTask(taskId: string, userId: string) {
  const task = await getTaskFor(taskId, userId);
  if (task.done) throw new HttpError(409, "Already done");
  return prisma.task.update({ where: { id: task.id }, data: { done: true, doneBy: userId } });
}

export async function deleteTask(taskId: string) {
  const task = await prisma.task.findUnique({ where: { id: taskId } });
  if (!task) throw new HttpError(404, "Task not found");
  await prisma.task.delete({ where: { id: task.id } });
}
