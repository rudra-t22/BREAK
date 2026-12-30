import { getAuth } from 'firebase-admin/auth';
import { FieldValue, getFirestore } from 'firebase-admin/firestore';
import { HttpsError, onCall } from 'firebase-functions/v2/https';

export const setupAccount = onCall(async (request) => {
  if (!request.auth) throw new HttpsError('unauthenticated', 'Sign in first');
  const { displayName, role } = request.data;

  await getFirestore().doc(`members/${request.auth.uid}`).set({ displayName: String(displayName).slice(0, 60) });
  // Only these two can be picked; staff is given by hand from the console
  if (role !== 'rider' && role !== 'driver') throw new HttpsError('invalid-argument', 'Unknown role');
  await getAuth().setCustomUserClaims(request.auth.uid, { role });

  return { ready: true };
});

export const joinGroup = onCall(async (request) => {
  if (!request.auth) throw new HttpsError('unauthenticated', 'Sign in first');

  const found = await getFirestore()
    .collection('groups')
    .where('joinCode', '==', String(request.data.code))
    .limit(1)
    .get();
  if (found.empty) throw new HttpsError('not-found', 'No group has this code');

  const group = found.docs[0];
  await group.ref.update({ memberIds: FieldValue.arrayUnion(request.auth.uid) });
  return { groupId: group.id, name: group.get('name') };
});
