import { createRoot } from "react-dom/client";
import { BrowserRouter, Link, Route, Routes } from "react-router-dom";
import Register from "./screens/Register.jsx";
import Tutors from "./screens/Tutors.jsx";
import Practice from "./screens/Practice.jsx";
import GuardianAccess from "./screens/GuardianAccess.jsx";

createRoot(document.getElementById("app")).render(
  <BrowserRouter>
    <nav>
      <Link to="/">Tutors</Link> <Link to="/practice">Practice</Link> <Link to="/join">Join</Link>{" "}
      <Link to="/guardian">Guardians</Link>
    </nav>
    <Routes>
      <Route path="/" element={<Tutors />} />
      <Route path="/join" element={<Register />} />
      <Route path="/practice" element={<Practice />} />
      <Route path="/guardian" element={<GuardianAccess />} />
    </Routes>
  </BrowserRouter>
);
