const { getDatabase, ServerValue } = require('firebase-admin/database');
const { HttpsError, onCall } = require('firebase-functions/v2/https');

exports.redeemVoucher = onCall(async (request) => {
  if (!request.auth) throw new HttpsError('unauthenticated', 'Pull up a chair first');
  const code = String(request.data.code || '').toUpperCase();
  if (!/^[A-Z0-9]{12,20}$/.test(code)) throw new HttpsError('invalid-argument', 'That is not a voucher');

  const db = getDatabase();
  const voucherRef = db.ref(`vouchers/${code}`);
  const voucher = (await voucherRef.get()).val();
  if (!voucher || voucher.usedBy) throw new HttpsError('not-found', 'Unknown or used voucher');

  await db.ref(`players/${request.auth.uid}/chips`).set(ServerValue.increment(voucher.chips));
  await voucherRef.update({ usedBy: request.auth.uid, usedAt: ServerValue.TIMESTAMP });
  return { chips: voucher.chips };
});
