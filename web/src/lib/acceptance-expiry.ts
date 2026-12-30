/// An acceptance is expired once its review date is before today, compared as text the way the
/// release gate and the technical report compare it, so a `YYYY-MM-DD` date stays valid through
/// that UTC day and an RFC3339 timestamp on that day is still current.
export function expiredAcceptanceDate(
  status: unknown,
  acceptExpiresAt: unknown,
  today: string = new Date().toISOString().slice(0, 10),
): string | null {
  if (status !== "accepted" || typeof acceptExpiresAt !== "string") return null;
  const expires = acceptExpiresAt.trim();
  if (!expires || !(expires < today)) return null;
  return expires;
}

/// The treatment whose review date decides whether the acceptance has expired: the latest one
/// recorded, ordered by `created_at` and then `id`, the same order the server uses. The history
/// list is ascending, but rows recorded in the same instant are only ordered by `id` on the server.
export function latestTreatmentId(rows: Array<Record<string, unknown>>): string | null {
  let latest: Record<string, unknown> | null = null;
  for (const row of rows) {
    if (latest === null) {
      latest = row;
      continue;
    }
    const at = String(row.created_at ?? "");
    const latestAt = String(latest.created_at ?? "");
    if (at > latestAt || (at === latestAt && String(row.id ?? "") > String(latest.id ?? ""))) {
      latest = row;
    }
  }
  return latest === null ? null : String(latest.id);
}

/// The review-date suffix of one treatment-history row. Only the latest treatment decides whether
/// the risk's acceptance has expired, so only that row reads `expired` once its date has passed
/// and the risk is still accepted. An older row keeps `expires`: its date is history, and a later
/// treatment may have replaced or cleared it.
export function treatmentReviewDateSuffix(
  acceptExpiresAt: unknown,
  decidesExpiry: boolean,
  riskStatus: unknown,
  today: string = new Date().toISOString().slice(0, 10),
): string {
  if (acceptExpiresAt === null || acceptExpiresAt === undefined) return "";
  const expires = String(acceptExpiresAt).trim();
  if (!expires) return "";
  if (decidesExpiry && expiredAcceptanceDate(riskStatus, expires, today)) {
    return ` · expired ${expires}`;
  }
  return ` · expires ${expires}`;
}
