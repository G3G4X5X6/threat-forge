import { useState } from "react";

/**
 * Hold `record` behind an identity that changes only when `signature` changes.
 *
 * A list refetch hands back a fresh object for the same row. The data-entry effects that seed an
 * editor from the selected record must not re-run on that new identity, or they would overwrite
 * whatever the analyst is typing. Depending on the object itself would do exactly that, which is
 * why those effects depend on a projection of it instead.
 *
 * This hook makes that projection the dependency: `signature` must encode every field the effect
 * reads, exactly like the dependency array it replaces, and the returned reference is stable while
 * the signature is. The effect can then depend on the record it actually reads.
 */
export function useRecordSnapshot<T>(record: T | null | undefined, signature: string): T | null {
  const [held, setHeld] = useState<{ signature: string; value: T | null }>({
    signature,
    value: record ?? null,
  });

  // Deriving state from props during render is the documented React pattern for this: React
  // re-renders immediately, so effects observe the new snapshot in the same commit.
  if (held.signature !== signature) {
    const next = { signature, value: record ?? null };
    setHeld(next);
    return next.value;
  }
  return held.value;
}
