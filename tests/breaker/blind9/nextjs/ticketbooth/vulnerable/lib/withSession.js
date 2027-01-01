import { getServerSession } from 'next-auth/next';
import { authOptions } from '../pages/api/auth/[...nextauth]';

export function withSession(handler) {
  return async (req, res) => {
    const session = await getServerSession(req, res, authOptions);
    if (!session) return res.status(401).json({ message: 'Please sign in' });
    req.viewer = session.user;
    return handler(req, res);
  };
}
