import Swal from "sweetalert2";

export async function confirmFollow(user: { username: string }) {
  const result = await Swal.fire({
    title: "Follow this person?",
    text: `You'll see posts from ${user.username} in your feed.`,
    footer: '<a href="/help/following">How does following work?</a>',
    showCancelButton: true,
  });
  return result.isConfirmed;
}
