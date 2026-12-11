/** `process.platform` reads `value` until the next call: a row stubs the platform a call reads, and puts the real one back after it. */
export function stubPlatform(value: NodeJS.Platform): void {
  Object.defineProperty(process, "platform", { value, configurable: true });
}

/** `run` while `process.platform` reads `value`; the platform read before it is put back once `run` returns or throws. */
export function onPlatform(value: NodeJS.Platform, run: () => void): void {
  const real = process.platform;
  stubPlatform(value);
  try {
    run();
  } finally {
    stubPlatform(real);
  }
}
