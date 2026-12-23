/**
 * Adds a listener for `unhandledRejection` and one for `uncaughtException`, each collecting what it
 * hears, for a row that claims nothing went unhandled: call it before the call, `stop()` in a
 * `finally`, and check both lists after a `setImmediate` flush.
 */
export function watchUnhandled(): { rejections: unknown[]; exceptions: unknown[]; stop(): void } {
  const rejections: unknown[] = [];
  const exceptions: unknown[] = [];
  const onRejection = (reason: unknown): void => {
    rejections.push(reason);
  };
  const onException = (err: unknown): void => {
    exceptions.push(err);
  };
  /* eslint-disable no-restricted-syntax -- the one home the rule sends every other listener to */
  process.on("unhandledRejection", onRejection);
  process.on("uncaughtException", onException);
  /* eslint-enable no-restricted-syntax */
  return {
    rejections,
    exceptions,
    stop(): void {
      process.off("unhandledRejection", onRejection);
      process.off("uncaughtException", onException);
    },
  };
}

/** What went unhandled while `run` ran and in the turn after it. */
export async function unhandledDuring(
  run: () => Promise<void>,
): Promise<{ rejections: unknown[]; exceptions: unknown[] }> {
  const watched = watchUnhandled();
  try {
    await run();
    await new Promise<void>((resolve) => setImmediate(resolve));
  } finally {
    watched.stop();
  }
  return { rejections: watched.rejections, exceptions: watched.exceptions };
}
