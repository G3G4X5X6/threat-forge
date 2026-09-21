import { useQuery } from "@tanstack/react-query";
import { Navigate, Route, Routes } from "react-router-dom";
import { client, hasToken } from "./api";
import ErrorBoundary from "./components/ErrorBoundary";
import AdminPage from "./pages/AdminPage";
import FindingsCenterPage from "./pages/FindingsCenterPage";
import LoginPage from "./pages/LoginPage";
import ProjectsPage from "./pages/ProjectsPage";
import SetupPage from "./pages/SetupPage";
import { DEFAULT_ADMIN_SECTION } from "./pages/admin/sections";
import { DEFAULT_FINDING_SECTION } from "./pages/findings/sections";
import WorkspacePage from "./pages/WorkspacePage";

export default function App() {
  const setup = useQuery({ queryKey: ["setup"], queryFn: client.setupStatus });
  const me = useQuery({
    queryKey: ["me"],
    queryFn: client.me,
    retry: false,
    enabled: hasToken() || setup.data?.complete === true,
  });

  if (setup.isLoading || (hasToken() && me.isLoading)) {
    return (
      <div className="auth-form">
        <p className="busy">Loading workspace…</p>
      </div>
    );
  }
  if (setup.isError) {
    return (
      <div className="auth-form">
        <p className="error">{(setup.error as Error).message}</p>
      </div>
    );
  }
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
    <ErrorBoundary>
      <Routes>
        <Route path="/login" element={authed ? <Navigate to="/projects" replace /> : <LoginPage />} />
        <Route path="/projects" element={authed ? <ProjectsPage user={me.data!} /> : <Navigate to="/login" replace />} />
        <Route
          path="/findings"
          element={
            authed ? <Navigate to={`/findings/${DEFAULT_FINDING_SECTION}`} replace /> : <Navigate to="/login" replace />
          }
        />
        <Route
          path="/findings/:section"
          element={authed ? <FindingsCenterPage user={me.data!} /> : <Navigate to="/login" replace />}
        />
        <Route
          path="/admin"
          element={
            authed ? <Navigate to={`/admin/${DEFAULT_ADMIN_SECTION}`} replace /> : <Navigate to="/login" replace />
          }
        />
        <Route path="/admin/:section" element={authed ? <AdminPage user={me.data!} /> : <Navigate to="/login" replace />} />
        <Route
          path="/models/:modelId"
          element={authed ? <WorkspacePage user={me.data!} /> : <Navigate to="/login" replace />}
        />
        <Route path="/" element={<Navigate to={authed ? "/projects" : "/login"} replace />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </ErrorBoundary>
  );
}
