// Sends a message to the shop chat when somebody makes an offer
const BOT_TOKEN = '7300000421:AAHmadeUpTubeglowBotToken0000000xQz';
const CHAT_ID = '-1000000000042';

export function notifyShop(text) {
  return fetch(`https://api.telegram.org/bot${BOT_TOKEN}/sendMessage`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ chat_id: CHAT_ID, text }),
  });
}
