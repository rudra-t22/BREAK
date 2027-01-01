import { withSession } from './withSession';

export function withStaff(handler) {
  return withSession((req, res) => {
    if (req.viewer.role !== 'staff') return res.status(403).json({ message: 'Staff only' });
    return handler(req, res);
  });
}
