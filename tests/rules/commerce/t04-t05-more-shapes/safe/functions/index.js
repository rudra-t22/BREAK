const { onCall } = require("firebase-functions/v2/https");
const { getFirestore, FieldValue } = require("firebase-admin/firestore");
const db = getFirestore();

exports.sendGems = onCall(async (request) => {
  const { friend, gems } = request.data;
  if (!Number.isInteger(gems) || gems < 1) throw new Error("Send at least one");
  const me = db.collection("players").doc(request.auth.uid);
  await db.runTransaction(async (tx) => {
    const snapshot = await tx.get(me);
    if (snapshot.data().gems < gems) throw new Error("Not enough gems");
    tx.update(me, { gems: FieldValue.increment(-gems) });
    tx.update(db.collection("players").doc(friend), { gems: FieldValue.increment(gems) });
  });
});

exports.orderCake = onCall(async (request) => {
  const { cakeId } = request.data;
  const { price } = (await db.doc(`cakes/${cakeId}`).get()).data();
  await db.collection("orders").add({ cakeId, price, uid: request.auth.uid });
});

exports.orderPies = onCall(async (request) => {
  const pie = (await db.doc(`pies/${request.data.pieId}`).get()).data();
  const total = pie.price * Math.max(1, request.data.howMany);
  return { total };
});
