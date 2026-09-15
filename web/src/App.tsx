import { useQuery } from "@tanstack/react-query";
import { Navigate, Route, Routes } from "react-router-dom";
import { client } from "./api";
import LoginPage from "./pages/LoginPage";
import ProjectsPage from "./pages/ProjectsPage";
import SetupPage from "./pages/SetupPage";
import WorkspacePage from "./pages/WorkspacePage";

export default function App() {
  const setup = useQuery({ queryKey: ["setup"], queryFn: client.setupStatus });
  const me = useQuery({
    queryKey: ["me"],
    queryFn: client.me,
    retry: false,
  });

  if (setup.isLoading) return <div className="center">Loading…</div>;
  if (setup.data && !setup.data.complete) {
    return (
      <Routes>
        <Route path="/setup" element={<SetupPage />} />
        <Route path="*" element={<Navigate to="/setup" replace />} />
      </Routes>
    );
  }

  const authed = Boolean(me.data);
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="/projects" element={authed ? <ProjectsPage user={me.data!} /> : <Navigate to="/login" replace />} />
      <Route path="/models/:modelId" element={authed ? <WorkspacePage user={me.data!} /> : <Navigate to="/login" replace />} />
      <Route
        path="/"
        element={<Navigate to={authed ? "/projects" : "/login"} replace />}
      />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
