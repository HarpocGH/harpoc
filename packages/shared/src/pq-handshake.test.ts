import { describe, expect, it } from "vitest";
import { isPqHandshakeRefusal } from "./pq-handshake.js";

const failure = (code: string, message = ""): Error => Object.assign(new Error(message), { code });

describe("isPqHandshakeRefusal", () => {
  it("takes the list's own codes without a text", () => {
    for (const code of [
      "ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE",
      "ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION",
      "ERR_SSL_UNSUPPORTED_PROTOCOL",
    ]) {
      expect(isPqHandshakeRefusal(failure(code)), code).toBe(true);
    }
  });

  it("takes EPROTO and HANDSHAKE_SSL_ERROR beside alert 40 or 70 or OpenSSL's 0A000102 alone", () => {
    for (const code of ["EPROTO", "HANDSHAKE_SSL_ERROR"]) {
      for (const text of [
        "SSL alert number 40\n",
        "SSL alert number 70\n",
        ":error:0A000102:SSL",
      ]) {
        expect(isPqHandshakeRefusal(failure(code, text)), `${code} ${text}`).toBe(true);
      }
      for (const text of [
        "",
        "SSL alert number 42\n",
        "SSL alert number 71\n",
        "SSL alert number 400\n",
        "alert 40",
        ":error:0A000152:SSL",
        ":error:0A0001020:SSL",
        "0A000102",
        "unsupported protocol",
      ]) {
        expect(isPqHandshakeRefusal(failure(code, text)), `${code} ${text}`).toBe(false);
      }
    }
  });

  it("an alert's text beside any other code, or without one, is no refusal", () => {
    const text = "SSL alert number 40\n";
    expect(isPqHandshakeRefusal(failure("ECONNRESET", text))).toBe(false);
    expect(isPqHandshakeRefusal(new Error(text))).toBe(false);
    expect(isPqHandshakeRefusal(text)).toBe(false);
  });

  it("judges the error it is handed, never its cause", () => {
    const refusal = failure("ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION");
    expect(isPqHandshakeRefusal(new Error("fetch failed", { cause: refusal }))).toBe(false);
  });

  it("answers false for what is no error and for a field that throws", () => {
    const throwing = {
      get code(): string {
        throw new Error("no code");
      },
    };
    const textless = { code: "EPROTO", message: 40 };
    for (const other of [undefined, null, 40, "EPROTO", {}, throwing, textless]) {
      expect(isPqHandshakeRefusal(other)).toBe(false);
    }
  });
});
