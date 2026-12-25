import { type ReactNode } from "react";
import { Navigate, NavLink, useParams } from "react-router-dom";
import type { AuthUser } from "../api";
import Shell from "../components/Shell";
import AccessSection from "./admin/AccessSection";
import AttackSection from "./admin/AttackSection";
import IntegrationsSection from "./admin/IntegrationsSection";
import AuditSection from "./admin/AuditSection";
import CatalogsSection from "./admin/CatalogsSection";
import LibrariesSection from "./admin/LibrariesSection";
import OrganizationSection from "./admin/OrganizationSection";
import ReportsSection from "./admin/ReportsSection";
import RetentionSection from "./admin/RetentionSection";
import RiskModelsSection from "./admin/RiskModelsSection";
import RulesSection from "./admin/RulesSection";
import { ADMIN_SECTIONS, DEFAULT_ADMIN_SECTION, type AdminSection } from "./admin/sections";
import TeamsSection from "./admin/TeamsSection";
import UsersSection from "./admin/UsersSection";

/**
 * Administration is a layout over one page per section (`/admin/:section`).
 *
 * Keeping the section list in one registry means the strip, the redirect for an
 * unknown section, and the body switch can never disagree about what exists.
 */
export default function AdminPage({ user }: { user: AuthUser }) {
  const { section } = useParams();
  const current = ADMIN_SECTIONS.find((item) => item.id === section);
  if (!current) {
    return <Navigate to={`/admin/${DEFAULT_ADMIN_SECTION}`} replace />;
  }
  return (
    <Shell user={user} title="Administration">
      <div className="page">
        <div className="page-head">
          <div>
            <h1 className="display">{current.label}</h1>
            <p className="kicker">{current.blurb}</p>
          </div>
        </div>
        <nav className="section-nav" aria-label="Administration sections">
          {ADMIN_SECTIONS.map((item) => (
            <NavLink key={item.id} to={`/admin/${item.id}`}>
              {item.label}
            </NavLink>
          ))}
        </nav>
        <AdminBody section={current.id} user={user} />
      </div>
    </Shell>
  );
}

function AdminBody({ section, user }: { section: AdminSection; user: AuthUser }) {
  // Every section key is required here, so a registry entry without a body is a
  // type error rather than a blank page.
  const bodies: Record<AdminSection, ReactNode> = {
    organization: <OrganizationSection />,
    users: <UsersSection />,
    teams: <TeamsSection />,
    access: <AccessSection />,
    catalogs: <CatalogsSection />,
    libraries: <LibrariesSection />,
    "risk-models": <RiskModelsSection />,
    rules: <RulesSection />,
    reports: <ReportsSection />,
    attack: <AttackSection />,
    integrations: <IntegrationsSection />,
    retention: <RetentionSection />,
    audit: <AuditSection user={user} />,
  };
  return <>{bodies[section]}</>;
}
