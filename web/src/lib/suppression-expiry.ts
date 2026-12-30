/// Whether a stored candidate suppression expiry has passed, using the same rule as the
/// backend `suppression_has_expired`: a blank expiry never lapses, a `YYYY-MM-DD` date lasts
/// through that UTC day (it expires when it is before today), and an RFC3339 timestamp expires
/// once it is at or before now. A value that is not RFC3339 is compared with now as text, the
/// way the backend falls back.
export function suppressionHasExpired(
  expiresAt: unknown,
  now: Date = new Date(),
): boolean {
  if (typeof expiresAt !== "string") return false;
  const raw = expiresAt.trim();
  if (!raw) return false;
  const nowIso = now.toISOString();
  if ([...raw].length === 10) return raw < nowIso.slice(0, 10);
  const parsed = parseRfc3339(raw);
  if (parsed === null) return raw <= nowIso;
  return parsed <= now.getTime();
}

const RFC3339 =
  /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(?:[Zz]|([+-])(\d{2}):(\d{2}))$/;

/// Milliseconds since the epoch for an RFC3339 timestamp, or null when the text is not RFC3339.
/// Fractional seconds are cut to milliseconds, as the backend formats them before comparing.
function parseRfc3339(raw: string): number | null {
  const match = RFC3339.exec(raw);
  if (!match) return null;
  const [, y, mo, d, h, mi, s, frac, sign, oh, om] = match;
  const year = Number(y);
  const month = Number(mo);
  const day = Number(d);
  const hour = Number(h);
  const minute = Number(mi);
  const second = Number(s);
  if (month < 1 || month > 12 || day < 1 || day > 31) return null;
  if (hour > 23 || minute > 59 || second > 60) return null;
  const offsetHour = oh === undefined ? 0 : Number(oh);
  const offsetMinute = om === undefined ? 0 : Number(om);
  if (offsetHour > 23 || offsetMinute > 59) return null;
  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  date.setUTCHours(hour, minute, Math.min(second, 59), 0);
  if (
    date.getUTCFullYear() !== year ||
    date.getUTCMonth() !== month - 1 ||
    date.getUTCDate() !== day
  ) {
    return null;
  }
  const millis = frac ? Number(frac.slice(0, 3).padEnd(3, "0")) : 0;
  const offset = (offsetHour * 60 + offsetMinute) * 60_000 * (sign === "-" ? -1 : 1);
  // A leap second (:60) is read as the end of that minute, close enough for an expiry check.
  const leap = second === 60 ? 1000 : 0;
  return date.getTime() + millis + leap - offset;
}

/// The expiry text shown after a stored review reason on the Review tab candidate detail.
/// An expired suppression has reopened the candidate as pending review, so the stored expiry
/// reads as expired and says the earlier suppression no longer holds.
export function suppressionExpirySuffix(
  expiresAt: unknown,
  now: Date = new Date(),
): string {
  if (expiresAt === null || expiresAt === undefined) return "";
  const expires = String(expiresAt).trim();
  if (!expires) return "";
  if (suppressionHasExpired(expires, now)) {
    return ` · expired ${expires} (earlier suppression no longer holds)`;
  }
  return ` · expires ${expires}`;
}

/// The standalone line shown when a stored suppression expiry has no review reason beside it.
export function suppressionExpiryLine(
  expiresAt: unknown,
  now: Date = new Date(),
): string {
  if (expiresAt === null || expiresAt === undefined) return "";
  const expires = String(expiresAt).trim();
  if (!expires) return "";
  if (suppressionHasExpired(expires, now)) {
    return `Suppression expired ${expires} (earlier suppression no longer holds)`;
  }
  return `Suppression expires ${expires}`;
}

/// Whether the Review tab candidate detail shows a stored suppression expiry for a candidate
/// in `status`. A suppression expiry describes a suppression, so it is shown while the
/// candidate is suppressed or while an expired suppression has reopened it as pending review.
/// Once the candidate is accepted or rejected, a later decision replaced the suppression, and
/// an expiry left on a row stored before accept and reject cleared it no longer describes it.
export function suppressionExpiryShown(status: unknown): boolean {
  return status !== "accepted" && status !== "rejected";
}
