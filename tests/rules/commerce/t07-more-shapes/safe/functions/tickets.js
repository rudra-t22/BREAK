const { onCall, HttpsError } = require("firebase-functions/v2/https");
const { getDatabase, ServerValue } = require("firebase-admin/database");

exports.useDrinkTicket = onCall(async (request) => {
  const db = getDatabase();
  const ticketRef = db.ref(`drinkTickets/${request.data.ticket}`);
  const { committed, snapshot } = await ticketRef.transaction((ticket) => {
    if (!ticket) return ticket;
    return ticket.usedAt ? undefined : { ...ticket, usedAt: Date.now() };
  });
  if (!committed) throw new HttpsError("not-found", "No such ticket");
  return { drink: snapshot.val().drink };
});

exports.claimWelcome = onCall(async (request) => {
  const db = getDatabase();
  await db.ref(`guests/${request.auth.uid}`).transaction((me) => {
    if (!me || me.welcomeDrinkTaken) return me;
    return { ...me, welcomeDrinkTaken: true, drinks: me.drinks + 1 };
  });
});
