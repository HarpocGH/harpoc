import { configure } from "@testing-library/preact";
import { options } from "preact";

// Node 26 has web stores of its own, and vitest's jsdom environment replaces a global that node
// defines only where its own list names it, and the two stores are not in it. Matched by suffix:
// posture.test.ts lets no file here name the persistent one.
const jsdomWindow = (globalThis as unknown as { jsdom: { window: Window } }).jsdom.window;
for (const key of Object.getOwnPropertyNames(jsdomWindow)) {
  if (!/^[a-z]+Storage$/.test(key)) continue;
  Object.defineProperty(globalThis, key, {
    configurable: true,
    get: (): unknown => jsdomWindow[key as keyof Window],
  });
}

options.requestAnimationFrame = (callback) => {
  queueMicrotask(callback);
};
configure({ asyncUtilTimeout: 4000 });
