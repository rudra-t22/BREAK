import type { GetServerSidePropsContext, NextApiRequest, NextApiResponse } from "next";
import { getServerSession } from "next-auth/next";
import { authOptions } from "../pages/api/auth/[...nextauth]";
import prisma from "./prisma";

type Req = NextApiRequest | GetServerSidePropsContext["req"];
type Res = NextApiResponse | GetServerSidePropsContext["res"];

export async function getOwner(req: Req, res: Res) {
  const session = (await getServerSession(req, res, authOptions)) as { ownerId: number } | null;
  if (!session) return null;
  return prisma.owner.findUnique({ where: { id: session.ownerId } });
}
