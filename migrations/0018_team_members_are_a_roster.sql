-- Teams are an organizational roster, not a permission scope.
--
-- docs/20 names exactly three authorization sources: the caller's organization role, a project
-- membership override, and a model membership override. Nothing is scoped to a team -- `projects`
-- and `threat_models` carry no team link -- so a role held "at a team" has nothing to bound. The
-- column only copied the (scope, user, role) shape of `project_members`; the API never required a
-- caller to choose it, hard-defaulting it to `role-member`, and no query ever read it.
--
-- Rebuilt rather than `DROP COLUMN` so the result does not depend on that statement's foreign-key
-- restrictions. The table is a roster, so the member rows are kept.
CREATE TABLE team_members_new (
    team_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    PRIMARY KEY (team_id, user_id),
    FOREIGN KEY (team_id) REFERENCES teams (id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

INSERT INTO team_members_new (team_id, user_id) SELECT team_id, user_id FROM team_members;

DROP TABLE team_members;

ALTER TABLE team_members_new RENAME TO team_members;
