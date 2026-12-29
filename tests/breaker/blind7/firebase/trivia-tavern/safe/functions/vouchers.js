const { getDatabase, ServerValue } = require('firebase-admin/database');
const { HttpsError, onCall } = require('firebase-functions/v2/https');

exports.redeemVoucher = onCall(async (request) => {
  if (!request.auth) throw new HttpsError('unauthenticated', 'Pull up a chair first');
  const code = String(request.data.code || '').toUpperCase();
  if (!/^[A-Z0-9]{12,20}$/.test(code)) throw new HttpsError('invalid-argument', 'That is not a voucher');

  const db = getDatabase();
  const voucherRef = db.ref(`vouchers/${code}`);
  // The transaction runs again when somebody else changed the voucher in the meantime.
  // Returning null for an empty cache makes the SDK fetch the real value first.
  const claim = await voucherRef.transaction((voucher) => {
    if (voucher === null) return null;
    if (voucher.usedBy) return undefined;
    return { ...voucher, usedBy: request.auth.uid, usedAt: Date.now() };
  });
  if (!claim.committed || !claim.snapshot.exists()) throw new HttpsError('not-found', 'Unknown or used voucher');

  const { chips } = claim.snapshot.val();
  await db.ref(`players/${request.auth.uid}/chips`).set(ServerValue.increment(chips));
  return { chips };
});
