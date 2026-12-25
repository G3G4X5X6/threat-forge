import { type ReactNode } from "react";
import { Navigate, NavLink, useParams } from "react-router-dom";
import type { AuthUser } from "../api";
import Shell from "../components/Shell";
import CandidatesSection from "./findings/CandidatesSection";
import ControlsSection from "./findings/ControlsSection";
import FindingsSection from "./findings/FindingsSection";
import RemediationSection from "./findings/RemediationSection";
import RisksSection from "./findings/RisksSection";
import { DEFAULT_FINDING_SECTION, FINDING_SECTIONS, type FindingSection } from "./findings/sections";

/**
 * The Findings Center is a layout over one queue per section (`/findings/:section`).
 *
 * The queues used to be four bands on one page, and the organization work hints
 * deep-linked to them by anchor. Each anchor is now a real route, so a hint opens
 * the queue on its own page instead of scrolling a very long one.
 */
export default function FindingsCenterPage({ user }: { user: AuthUser }) {
  const { section } = useParams();
  const current = FINDING_SECTIONS.find((item) => item.id === section);
  if (!current) {
    return <Navigate to={`/findings/${DEFAULT_FINDING_SECTION}`} replace />;
  }
  return (
    <Shell user={user} title="Findings Center">
      <div className="page">
        <div className="page-head">
          <div>
            <h1 className="display">{current.label}</h1>
            <p className="kicker">{current.blurb}</p>
          </div>
        </div>
        <nav className="section-nav" aria-label="Findings sections">
          {FINDING_SECTIONS.map((item) => (
            <NavLink key={item.id} to={`/findings/${item.id}`}>
              {item.label}
            </NavLink>
          ))}
        </nav>
        <FindingsBody section={current.id} />
      </div>
    </Shell>
  );
}

function FindingsBody({ section }: { section: FindingSection }) {
  // Every queue key is required here, so a registry entry without a body is a
  // type error rather than a blank page.
  const bodies: Record<FindingSection, ReactNode> = {
    candidates: <CandidatesSection />,
    controls: <ControlsSection />,
    risks: <RisksSection />,
    findings: <FindingsSection />,
    remediation: <RemediationSection />,
  };
  return <>{bodies[section]}</>;
}
