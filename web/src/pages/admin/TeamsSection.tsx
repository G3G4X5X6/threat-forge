import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { client } from "../../api";
import QueryError from "../../components/QueryError";
import { useUi } from "../../store";

export default function TeamsSection() {
  return <TeamsPanel />;
}

function TeamsPanel() {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const teams = useQuery({ queryKey: ["teams"], queryFn: client.teams });
  const users = useQuery({ queryKey: ["users"], queryFn: client.users });
  const [name, setName] = useState("Security");
  const create = useMutation({
    mutationFn: () => client.createTeam(name),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["teams"] });
      toast("Team created");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  return (
    <section className="admin-block">
      <h2 className="display panel-title">Teams</h2>
      <p className="kicker">
        Teams group people for organization and reporting. Membership grants no permissions — access
        comes from a user&apos;s organization role and any project or model override.
      </p>
      <form
        className="row"
        onSubmit={(e) => {
          e.preventDefault();
          create.mutate();
        }}
      >
        <input className="search field-md" value={name} onChange={(e) => setName(e.target.value)} aria-label="Team name" />
        <button className="btn" type="submit" disabled={create.isPending}>
          {create.isPending ? "Creating…" : "Create team"}
        </button>
      </form>
      {teams.isError && (
        <QueryError message={(teams.error as Error).message} onRetry={() => void teams.refetch()} />
      )}
      {users.isError && (
        <QueryError message={(users.error as Error).message} onRetry={() => void users.refetch()} />
      )}
      <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Team</th>
            <th scope="col">Members</th>
          </tr>
        </thead>
        <tbody>
          {teams.isLoading && (
            <tr>
              <td colSpan={2} className="empty-row">
                <span className="busy" role="status" aria-busy="true">Loading teams…</span>
              </td>
            </tr>
          )}
          {!teams.isLoading && (teams.data ?? []).length === 0 && (
            <tr>
              <td colSpan={2} className="empty-row">No teams yet.</td>
            </tr>
          )}
          {(teams.data ?? []).map((t) => (
            <TeamRow
              key={String(t.id)}
              teamId={String(t.id)}
              teamName={String(t.name)}
              users={users.data ?? []}
            />
          ))}
        </tbody>
      </table>
      </div>
    </section>
  );
}

function TeamRow({
  teamId,
  teamName,
  users,
}: {
  teamId: string;
  teamName: string;
  users: Array<Record<string, unknown>>;
}) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const members = useQuery({
    queryKey: ["team-members", teamId],
    queryFn: () => client.teamMembers(teamId),
  });
  const [pick, setPick] = useState("");
  const refresh = () => void qc.invalidateQueries({ queryKey: ["team-members", teamId] });
  const add = useMutation({
    mutationFn: (userId: string) => client.addTeamMember(teamId, userId),
    onSuccess: () => {
      setPick("");
      refresh();
      toast("Member added");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const remove = useMutation({
    mutationFn: (userId: string) => client.removeTeamMember(teamId, userId),
    onSuccess: () => {
      refresh();
      toast("Member removed");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const rows = members.data ?? [];
  const memberIds = new Set(rows.map((row) => String(row.user_id)));
  const options = users.filter((user) => !memberIds.has(String(user.id)));

  return (
    <tr>
      <td>{teamName}</td>
      <td>
        {members.isLoading && <span className="busy" role="status" aria-busy="true">Loading members…</span>}
        {!members.isLoading && rows.length === 0 && <span className="kicker">No members</span>}
        {rows.map((row) => (
          <div className="row-sm" key={String(row.user_id)}>
            <span>
              {String(row.display_name ?? row.email)}{" "}
              <span className="kicker">{String(row.email ?? "")}</span>
            </span>
            <button
              className="btn btn-danger"
              type="button"
              disabled={remove.isPending}
              onClick={() => remove.mutate(String(row.user_id))}
              aria-label={`Remove ${String(row.email ?? row.user_id)} from ${teamName}`}
            >
              {remove.isPending ? "Removing…" : "Remove"}
            </button>
          </div>
        ))}
        <div className="row-sm row-tight">
          <select
            value={pick}
            onChange={(e) => setPick(e.target.value)}
            aria-label={`Add a member to ${teamName}`}
          >
            <option value="">Select user</option>
            {options.map((user) => (
              <option key={String(user.id)} value={String(user.id)}>
                {String(user.display_name ?? user.email)}
              </option>
            ))}
          </select>
          <button
            className="btn"
            type="button"
            disabled={!pick || add.isPending}
            onClick={() => add.mutate(pick)}
          >
            {add.isPending ? "Adding…" : "Add member"}
          </button>
        </div>
      </td>
    </tr>
  );
}
