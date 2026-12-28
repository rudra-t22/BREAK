import AdminDashboard from "./components/AdminDashboard";
import CheerWall from "./components/CheerWall";
import Tickets from "./components/Tickets";

export default function App() {
  if (location.pathname === "/admin") return <AdminDashboard />;
  return (
    <main>
      <Tickets />
      <CheerWall />
    </main>
  );
}
