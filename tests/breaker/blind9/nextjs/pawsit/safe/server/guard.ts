import type { GetServerSidePropsContext, NextApiRequest, NextApiResponse } from 'next';
import { fromNodeHeaders } from 'better-auth/node';
import { auth } from './auth';

export async function sessionFrom(req: NextApiRequest | GetServerSidePropsContext['req']) {
  return auth.api.getSession({ headers: fromNodeHeaders(req.headers) });
}

export async function signedIn(req: NextApiRequest, res: NextApiResponse) {
  const current = await sessionFrom(req);
  if (!current) {
    res.status(401).json({ error: 'sign in first' });
    return null;
  }
  return current.user;
}
