export function gitEnv(emptyConfigPath: string): NodeJS.ProcessEnv {
  return {
    ...process.env,
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: emptyConfigPath,
    GIT_TERMINAL_PROMPT: "0",
    GIT_AUTHOR_NAME: "harpoc-test",
    GIT_AUTHOR_EMAIL: "test@example.com",
    GIT_COMMITTER_NAME: "harpoc-test",
    GIT_COMMITTER_EMAIL: "test@example.com",
  };
}
