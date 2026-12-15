import type { IncomingMessage } from "node:http";
import { Socket } from "node:net";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Mock } from "vitest";
import { ErrorCode, VaultError } from "@harpoc/shared";
import type { Admission, Authenticated } from "./admission.js";
import { createConnectPath } from "./connect-path.js";
import type { ConnectPathState } from "./connect-path.js";
import type { HeldConnect, TunnelHost } from "./connect.js";
import { createConnectSlots } from "./connect-slots.js";
import { createPassTunnels } from "./pass-tunnel.js";
import type { Refusal } from "./proxy-refusal.js";
import { RefusalBudget } from "./refusal-budget.js";

/** A refused credential as `authenticate` makes it. */
const REFUSED: Refusal = {
  status: 401,
  error: new VaultError(ErrorCode.INVALID_TOKEN, "Malformed Proxy-Authorization header"),
  headers: { "www-authenticate": 'Bearer realm="harpoc"' },
};
const LISTENER = { trusted: undefined, tcp: true, ca: undefined };
const REQUEST = { url: "example.com:443", headers: {} } as IncomingMessage;

let admit: Mock<Admission["admit"]>;
let bounded: Mock<Admission["bounded"]>;
let refuseConnect: Mock<ConnectPathState["refuseConnect"]>;
let held: { release: Mock<HeldConnect["release"]>; drop: Mock<HeldConnect["drop"]> };
/** Settles the admission `admit` was asked for. */
let settle: (auth: Authenticated | Refusal) => void;

beforeEach(() => {
  admit = vi.fn<Admission["admit"]>(
    () =>
      new Promise((resolve) => {
        settle = resolve;
      }),
  );
  bounded = vi.fn<Admission["bounded"]>((refusal) => refusal);
  refuseConnect = vi.fn<ConnectPathState["refuseConnect"]>();
  held = { release: vi.fn<HeldConnect["release"]>(), drop: vi.fn<HeldConnect["drop"]>() };
});

/** `createConnectPath` on stubs: every member but `admit`, `bounded`, `refuseConnect` and `held` is one the admission's refusal never reaches. */
function connectPath(): ReturnType<typeof createConnectPath> {
  const tunnels: TunnelHost = {
    open: vi.fn(),
    tunnelOf: vi.fn(),
    closing: vi.fn(),
    close: vi.fn(),
  };
  return createConnectPath({
    engine: { assertProxyConsumer: vi.fn(), proxyBrokersAuthority: vi.fn() },
    admission: { admit, tunnelled: vi.fn(), bounded },
    budget: new RefusalBudget(),
    passSpecs: [],
    passTunnels: createPassTunnels(),
    interceptSlots: createConnectSlots(),
    tunnels,
    timeoutMs: 1_000,
    closed: () => false,
    gate: vi.fn(),
    hostRefused: vi.fn(),
    passLimited: vi.fn(),
    passRecorded: vi.fn(),
    passRefused: vi.fn(),
    refuseConnect,
    journal: vi.fn(),
  });
}

describe("createConnectPath — a refused credential's admission settling after its client is gone (§ 5.8)", () => {
  it("the socket destroyed before admit settles with a refused credential: bounded, refuseConnect and held.drop are not called — no minute of the credential's code is spent", async () => {
    const socket = new Socket();
    const admitted = connectPath().tunnelAdmitted(REQUEST, socket, held, LISTENER);

    socket.destroy();
    settle(REFUSED);
    await admitted;

    expect(admit).toHaveBeenCalledTimes(1);
    expect(bounded).toHaveBeenCalledTimes(0);
    expect(refuseConnect).toHaveBeenCalledTimes(0);
    expect(held.drop).toHaveBeenCalledTimes(0);
  });

  it("the socket live when admit settles with a refused credential: bounded once with it, and refuseConnect with the refusal bounded answered, nothing given yet", async () => {
    const judged: Refusal = { ...REFUSED };
    bounded.mockReturnValueOnce(judged);
    const socket = new Socket();
    const admitted = connectPath().tunnelAdmitted(REQUEST, socket, held, LISTENER);

    settle(REFUSED);
    await admitted;
    socket.destroy();

    expect(bounded.mock.calls).toEqual([[REFUSED]]);
    expect(bounded.mock.calls[0]?.[0]).toBe(REFUSED);
    expect(refuseConnect.mock.calls).toEqual([[socket, judged, undefined]]);
    expect(refuseConnect.mock.calls[0]?.[1]).toBe(judged);
    expect(held.drop).toHaveBeenCalledTimes(1);
  });
});
