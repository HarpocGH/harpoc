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
  process.on("unhandledRejection", onRejection);
  process.on("uncaughtException", onException);
  return {
    rejections,
    exceptions,
    stop(): void {
      process.off("unhandledRejection", onRejection);
      process.off("uncaughtException", onException);
    },
  };
}
