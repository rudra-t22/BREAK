const { randomBytes } = require('node:crypto');

// 144 random bits, sent as part of the invite link
function inviteCode() {
  return randomBytes(18).toString('base64url');
}

module.exports = { inviteCode };
