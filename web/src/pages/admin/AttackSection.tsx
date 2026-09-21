import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { client } from "../../api";
import QueryError from "../../components/QueryError";
import { useUi } from "../../store";

export default function AttackSection() {
  return <AttackCatalogPanel />;
}

function AttackCatalogPanel() {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const catalog = useQuery({ queryKey: ["attack-catalog"], queryFn: client.attackCatalog });
  const upload = useMutation({
    mutationFn: (stix: unknown) => client.uploadAttackCatalog(stix),
    onSuccess: (meta) => {
      void qc.invalidateQueries({ queryKey: ["attack-catalog"] });
      void qc.invalidateQueries({ queryKey: ["taxonomy"] });
      toast(`ATT&CK ${meta.spec_version} imported (${meta.technique_count} techniques)`);
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  return (
    <section className="admin-block" id="attack-catalog">
      <h2 className="display panel-title">ATT&amp;CK catalog</h2>
      <p className="kicker">
        Instance-wide Enterprise catalog. Upload a STIX 2.1 bundle to replace it. No live MITRE fetch.
      </p>
      {catalog.isError && (
        <QueryError message={(catalog.error as Error).message} onRetry={() => void catalog.refetch()} />
      )}
      {catalog.data && (
        <p>
          spec {catalog.data.spec_version} · {catalog.data.tactic_count} tactics ·{" "}
          {catalog.data.technique_count} techniques · source {catalog.data.source}
        </p>
      )}
      <label className="field">
        <span>Replace the ATT&amp;CK catalog from a STIX bundle</span>
        <input
          type="file"
          accept=".json,application/json"
          disabled={upload.isPending}
          onChange={(event) => {
            const file = event.target.files?.[0];
            event.target.value = "";
            if (!file) return;
            void file.text().then((text) => {
              try {
                upload.mutate(JSON.parse(text));
              } catch {
                toast("STIX bundle is not valid JSON");
              }
            });
          }}
        />
      </label>
      {upload.isPending && (
        <p className="busy" role="status" aria-busy="true">
          Replacing the ATT&amp;CK catalog…
        </p>
      )}
    </section>
  );
}
