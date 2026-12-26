export async function notifySales(message: string) {
  await fetch("https://slack.com/api/chat.postMessage", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: "Bearer xoxb-FAKE-0123456789",
    },
    body: JSON.stringify({ channel: "#sales", text: message }),
  });
}
