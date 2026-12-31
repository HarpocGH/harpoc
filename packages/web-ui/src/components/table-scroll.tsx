import type { ComponentChildren } from "preact";

/**
 * The one place a wide table scrolls. A bare table widens the page, and the
 * navigation and the lock state then leave the window with the columns. The
 * `tabIndex` is for a browser that leaves a scroller out of the tab order
 * (WebKit 26 for any table, Chrome 159 for one that holds a link or a button):
 * in WebKit a table without either would then not scroll by keyboard.
 */
export function TableScroll({ label, children }: { label: string; children: ComponentChildren }) {
  return (
    <div class="table-scroll" role="region" aria-label={label} tabIndex={0}>
      {children}
    </div>
  );
}
