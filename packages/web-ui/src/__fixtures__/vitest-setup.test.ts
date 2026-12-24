import { expect, it } from "vitest";

const jsdomWindow = (globalThis as unknown as { jsdom: { window: Window } }).jsdom.window;

it("localStorage and sessionStorage are the stores of jsdom's window, never node's own", () => {
  expect({
    localStorage: Object.is(window.localStorage, jsdomWindow.localStorage),
    sessionStorage: Object.is(window.sessionStorage, jsdomWindow.sessionStorage),
  }).toEqual({ localStorage: true, sessionStorage: true });
});
