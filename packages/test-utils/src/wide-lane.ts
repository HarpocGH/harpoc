export function wideLaneViolation(remedy: string, refused: number): string {
  return `real Argon2id derivations refused in the wide lane: ${refused}. ${remedy}`;
}

const refusals = new WeakSet<WeakKey>();

export function refuseDerivation(refused: { count: number }): () => Promise<never> {
  const refuse = (): Promise<never> => {
    refused.count += 1;
    return Promise.reject(new Error("refused in the wide lane"));
  };
  refusals.add(refuse);
  return refuse;
}

export function isDerivationRefusal(candidate: unknown): boolean {
  return refusals.has(candidate as WeakKey);
}
