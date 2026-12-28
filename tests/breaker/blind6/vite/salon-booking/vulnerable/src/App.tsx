import { BrowserRouter, Route, Routes } from "react-router-dom";
import Signup from "./pages/Signup";
import Reviews from "./pages/Reviews";
import AdminBookings from "./pages/AdminBookings";

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<Reviews />} />
        <Route path="/signup" element={<Signup />} />
        <Route path="/admin" element={<AdminBookings />} />
      </Routes>
    </BrowserRouter>
  );
}
