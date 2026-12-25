// Without this file, vitest started at the root collects every package's tests as one project, at
// the default width and with no guard on the real Argon2id, which takes 2 GiB a derivation.
throw new Error(
  'No suite runs from the root: run "pnpm test", or "pnpm --filter <package> test" for one package.',
);
