const { randomBytes } = require('node:crypto');
const { getDatabase } = require('firebase-admin/database');
const { HttpsError, onCall } = require('firebase-functions/v2/https');
const nodemailer = require('nodemailer');

const mailer = () => nodemailer.createTransport(process.env.SMTP_URL);
const keyOf = (email) => Buffer.from(String(email).toLowerCase()).toString('base64url');

// Hosts sign in on the tablet behind the bar with their mail address and a PIN
exports.forgotHostPin = onCall(async ({ data }) => {
  const hostRef = getDatabase().ref(`hosts/${keyOf(data.email)}`);
  const host = (await hostRef.get()).val();

  if (host) {
    const resetCode = randomBytes(16).toString('hex');
    await hostRef.child('reset').set({ code: resetCode, expires: Date.now() + 30 * 60 * 1000 });
    await mailer().sendMail({
      from: 'bar@trivia-tavern.example',
      to: host.email,
      subject: 'Your new host PIN',
      text: `Use this code to choose a new PIN: ${resetCode}`,
    });
  }
  return { sent: true };
});

exports.resetHostPin = onCall(async ({ data }) => {
  const hostRef = getDatabase().ref(`hosts/${keyOf(data.email)}`);
  const reset = (await hostRef.child('reset').get()).val();
  if (!reset || reset.expires < Date.now() || reset.code !== String(data.code)) {
    throw new HttpsError('permission-denied', 'This code does not work');
  }
  if (!/^\d{8}$/.test(String(data.pin))) throw new HttpsError('invalid-argument', 'Use 8 digits');
  await hostRef.update({ pin: String(data.pin), reset: null });
  return { changed: true };
});
