import type { IncomingMessage } from "node:http";
import { Socket } from "node:net";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Mock } from "vitest";
import {
  ErrorCode,
  MAX_PROXY_INTERCEPT_TUNNELS,
  TokenPrincipalType,
  VaultError,
  proxySocketCaller,
} from "@harpoc/shared";
import type { CallerContext } from "@harpoc/shared";
import type { Admission, Authenticated } from "./admission.js";
import type { CaChain, LeafCache } from "./ca.js";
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
function connectPath(extra: Partial<ConnectPathState> = {}): ReturnType<typeof createConnectPath> {
  const tunnels: TunnelHost = {
    open: vi.fn(),
    tunnelOf: vi.fn(),
    closing: vi.fn(),
    close: vi.fn(),
  };
  return createConnectPath({
    engine: { assertProxyConsumer: vi.fn(), proxyBrokersAuthority: vi.fn() },
    admission: { admit, tunnelled: vi.fn(), ended: vi.fn(), bounded },
    budget: new RefusalBudget(),
    passSpecs: [],
    classical: undefined,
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
    handshakeFailed: vi.fn(),
    journal: vi.fn(),
    ...extra,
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

describe("createConnectPath — the chain an intercepted CONNECT's leaf is asked of", () => {
  const token = (principal_type: TokenPrincipalType, principal_id: string): Authenticated => {
    const caller: CallerContext = { principal_type, principal_id, interface: "proxy" };
    return { token: {}, caller, raw: "tok" } as unknown as Authenticated;
  };
  const tokenless = (consumer: string, by: "socket" | "uid"): Authenticated => ({
    caller: proxySocketCaller(consumer, ["api-key"], by),
    trusted: { consumer, secrets: ["api-key"], by },
  });

  it.each<[string, CaChain, Authenticated, number]>([
    ["agent-b's token", "classical", token(TokenPrincipalType.AGENT, "agent-b"), 0],
    ["agent-b's trusted socket", "classical", tokenless("agent-b", "socket"), 0],
    ["agent-b's declared uid", "classical", tokenless("agent-b", "uid"), 0],
    ["agent-a's token", "primary", token(TokenPrincipalType.AGENT, "agent-a"), 1],
    ["agent-a's trusted socket", "primary", tokenless("agent-a", "socket"), 1],
    ["agent-a's declared uid", "primary", tokenless("agent-a", "uid"), 1],
    ["AGENT-B's token", "primary", token(TokenPrincipalType.AGENT, "AGENT-B"), 1],
    ["a user's token named agent-b", "primary", token(TokenPrincipalType.USER, "agent-b"), 1],
    ["a tool's token named agent-b", "primary", token(TokenPrincipalType.TOOL, "agent-b"), 1],
  ])(
    "where agent-b alone is named classical, %s is judged by its principal: the %s chain, and a failed handshake is told for the primary one alone",
    async (_title, chain, auth, told) => {
      const contextFor = vi.fn<LeafCache["contextFor"]>(() => ({}) as never);
      const open = vi.fn<TunnelHost["open"]>();
      const handshakeFailed = vi.fn<ConnectPathState["handshakeFailed"]>();
      const listener = {
        trusted: undefined,
        tcp: true,
        ca: { hosts: ["example.com"], leaves: { contextFor } as unknown as LeafCache },
      };
      const socket = new Socket();
      const admitted = connectPath({
        classical: { agents: new Set(["agent-b"]), expired: false },
        tunnels: { open, tunnelOf: vi.fn(), closing: vi.fn(), close: vi.fn() },
        handshakeFailed,
      }).tunnelAdmitted(REQUEST, socket, held, listener);
      settle(auth);
      await admitted;
      socket.destroy();

      expect(contextFor.mock.calls).toEqual([["example.com", chain]]);
      expect(open).toHaveBeenCalledTimes(1);
      open.mock.calls[0]?.[4]?.();
      expect(handshakeFailed.mock.calls).toEqual(
        told === 0 ? [] : [[(auth as { caller: CallerContext }).caller]],
      );
    },
  );

  it("the intercepted tunnels' cap still counts by the caller's principal, type and id", async () => {
    const reserve = vi.fn(() => undefined);
    const socket = new Socket();
    const admitted = connectPath({ interceptSlots: { reserve } }).tunnelAdmitted(
      REQUEST,
      socket,
      held,
      {
        trusted: undefined,
        tcp: true,
        ca: { hosts: ["example.com"], leaves: {} as LeafCache },
      },
    );
    settle(token(TokenPrincipalType.TOOL, "agent-b"));
    await admitted;
    socket.destroy();

    expect(reserve.mock.calls).toEqual([["tool:agent-b", MAX_PROXY_INTERCEPT_TUNNELS]]);
  });
});
