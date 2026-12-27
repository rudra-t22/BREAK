const AdminPage = async () => {
  const res = await fetch("https://api.example.com/users");
  return <pre>{await res.text()}</pre>;
};
export default AdminPage;
