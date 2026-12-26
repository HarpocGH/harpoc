/**
 * A certificate's subject as the vault stores it, `""` for an empty one: node 24.19.0 to 24.22.0
 * answer `undefined` there, against the getter's type, and the stored column takes no NULL.
 */
export function certificateSubjectOf(certificate: {
  readonly subject: string | undefined;
}): string {
  return certificate.subject ?? "";
}
