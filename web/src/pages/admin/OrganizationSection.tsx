import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import { client } from "../../api";
import { useUi } from "../../store";

export default function OrganizationSection() {
  return <OrganizationPanel />;
}

function OrganizationPanel() {
  const toast = useUi((s) => s.toast);
  const [name, setName] = useState("");
  const rename = useMutation({
    mutationFn: () => client.renameOrganization(name),
    onSuccess: (org) => {
      toast(`Organization renamed to ${String(org.name)}`);
      setName("");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  return (
    <section className="admin-block">
      <h2 className="display panel-title">Organization</h2>
      <form
        className="row"
        onSubmit={(e) => {
          e.preventDefault();
          rename.mutate();
        }}
      >
        <input
          className="search field-xl"
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="New organization name"
          aria-label="Organization name"
          required
        />
        <button className="btn btn-primary" type="submit" disabled={rename.isPending || !name.trim()}>
          {rename.isPending ? "Renaming…" : "Rename"}
        </button>
      </form>
    </section>
  );
}
