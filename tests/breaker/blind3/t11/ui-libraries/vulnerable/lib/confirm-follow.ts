import Swal from "sweetalert2";

export async function confirmFollow(user: { username: string }) {
  const result = await Swal.fire({
    title: "Follow this person?",
    html: `You'll see posts from <b>${user.username}</b> in your feed.`,
    showCancelButton: true,
  });
  return result.isConfirmed;
}
