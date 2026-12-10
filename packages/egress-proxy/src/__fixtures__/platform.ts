/** `process.platform` reads `value` until the next call: a row stubs the platform a call reads, and puts the real one back after it. */
export function stubPlatform(value: NodeJS.Platform): void {
  Object.defineProperty(process, "platform", { value, configurable: true });
}
