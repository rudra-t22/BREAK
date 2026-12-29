const { onCall, HttpsError } = require("firebase-functions/v2/https");
const { getDatabase, ServerValue } = require("firebase-admin/database");

exports.useDrinkTicket = onCall(async (request) => {
  const db = getDatabase();
  const ticketRef = db.ref(`drinkTickets/${request.data.ticket}`);
  const ticket = (await ticketRef.once("value")).val();
  if (!ticket || ticket.usedAt) throw new HttpsError("not-found", "No such ticket");
  await ticketRef.update({ usedAt: ServerValue.TIMESTAMP });
  return { drink: ticket.drink };
});

exports.claimWelcome = onCall(async (request) => {
  const db = getDatabase();
  const me = (await db.ref(`guests/${request.auth.uid}`).get()).val();
  if (me.welcomeDrinkTaken) throw new HttpsError("already-exists", "Cheers, but no");
  await db.ref(`guests/${request.auth.uid}`).update({
    welcomeDrinkTaken: true,
    drinks: me.drinks + 1,
  });
});
