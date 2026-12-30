import { getFirestore } from 'firebase-admin/firestore';
import { HttpsError, onCall } from 'firebase-functions/v2/https';

export const bookSeats = onCall(async (request) => {
  if (!request.auth) throw new HttpsError('unauthenticated', 'Sign in first');
  const { rideId, seats } = request.data;
  const db = getFirestore();
  const rideRef = db.collection('rides').doc(rideId);

  await db.runTransaction(async (tx) => {
    const ride = await tx.get(rideRef);
    if (!ride.exists) throw new HttpsError('not-found', 'Ride not found');
    if (ride.get('seatsLeft') < seats) throw new HttpsError('failed-precondition', 'The car is full');

    tx.update(rideRef, { seatsLeft: ride.get('seatsLeft') - seats });
    tx.set(rideRef.collection('seats').doc(request.auth.uid), { seats, bookedAt: Date.now() });
  });

  return { booked: seats };
});

export const cancelRide = onCall(async (request) => {
  if (!request.auth) throw new HttpsError('unauthenticated', 'Sign in first');

  await getFirestore().collection('rides').doc(request.data.rideId).delete();
  return { cancelled: true };
});

// The dashboard of the staff counts rides per day
export const rideCount = onCall(async (request) => {
  if (request.auth?.token.role !== 'staff') throw new HttpsError('permission-denied', 'Staff only');
  const total = await getFirestore().collection('rides').count().get();
  return { total: total.data().count };
});
