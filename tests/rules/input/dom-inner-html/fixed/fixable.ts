export function greet(user: User) {
  document.getElementById("name")!.textContent = user.name;
}
