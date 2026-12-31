import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { ErrorCode, VaultError } from "@harpoc/shared";
import { assertKeyMatchesCert, parseCertificate, splitChain } from "./pem-parser.js";
import { expectAbsent, expectVaultError, longScalarKey } from "@harpoc/test-utils";

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), "__fixtures__", "certs");
const fx = (n: string): string => readFileSync(join(FIXTURES, n), "utf8");
const CORE_CERTS = new URL("../../core/src/__fixtures__/certs/", import.meta.url);
const NO_SUBJECT_CERT = readFileSync(new URL("no-subject-cert.pem", CORE_CERTS), "utf8");

describe("parseCertificate", () => {
  it("extracts subject, dates and SANs", () => {
    const p = parseCertificate(fx("rsa-cert.pem"));
    expect(p.subject).toContain("fixture.example.com");
    expect(p.sans).toEqual(["fixture.example.com", "alt.example.com"]);
    expect(p.notAfter).toBeGreaterThan(p.notBefore);
  });
  it("reads a certificate without a subject", () => {
    expect(parseCertificate(NO_SUBJECT_CERT)).toMatchObject({
      subject: "",
      issuer: "CN=harpoc-second-ca",
      sans: ["no-subject.example.com"],
    });
  });
  it("throws CERT_INVALID on malformed PEM", () => {
    expect(() => parseCertificate("not a pem")).toThrow(
      expect.objectContaining({ code: ErrorCode.CERT_INVALID }),
    );
  });
  it("parses the first block of a raw, un-split two-cert bundle", () => {
    const bundle = fx("rsa-cert.pem") + fx("ec-cert.pem");
    expect(parseCertificate(bundle).subject).toContain("fixture.example.com");
  });
});

describe("splitChain", () => {
  it("splits a two-cert bundle into leaf + chain", () => {
    const bundle = fx("rsa-cert.pem") + fx("ec-cert.pem");
    const { leaf, chain } = splitChain(bundle);
    expect(leaf).toContain("BEGIN CERTIFICATE");
    expect(chain).toContain("BEGIN CERTIFICATE");
    expect(parseCertificate(leaf).subject).toContain("fixture.example.com");
  });
  it("returns null chain for a single cert", () => {
    expect(splitChain(fx("rsa-cert.pem")).chain).toBeNull();
  });
  it("throws CERT_INVALID when no certificate block is found", () => {
    expect(() => splitChain("no pem here")).toThrow(
      expect.objectContaining({ code: ErrorCode.CERT_INVALID }),
    );
  });
  it.each([
    { given: "a Buffer of a certificate", value: Buffer.from(fx("rsa-cert.pem")) },
    { given: "undefined", value: undefined },
    { given: "null", value: null },
    { given: "a number", value: 7 },
    { given: "an object", value: {} },
  ])(
    "what code without the types hands in place of a text is refused as one without a block: $given",
    async ({ value }) => {
      const err = await expectVaultError(() => splitChain(value as never), ErrorCode.CERT_INVALID);
      expect(err.message).toBe("Certificate invalid: no certificate block found");
    },
  );
});

const BEGIN = "-----BEGIN CERTIFICATE-----";
const END = "-----END CERTIFICATE-----";

/**
 * The pattern by which `splitChain` found the blocks before it read a text in one pass: the oracle of
 * the rows below, no copy to fold into the product. Its cost grows with the square of the length, so
 * no text of theirs is long.
 */
const ORACLE_PATTERN = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;

type Split = ReturnType<typeof splitChain> | "no certificate block";

function splitByOracle(text: string): Split {
  const [leaf, ...rest] = text.match(ORACLE_PATTERN) ?? [];
  if (leaf === undefined) return "no certificate block";
  return { leaf, chain: rest.length > 0 ? rest.join("\n") : null };
}

function split(text: string): Split {
  try {
    return splitChain(text);
  } catch (err) {
    if (
      err instanceof VaultError &&
      err.message === "Certificate invalid: no certificate block found"
    ) {
      return "no certificate block";
    }
    throw err;
  }
}

/** The first few texts of which the two answer otherwise, each by its place in the list and its end. */
function differing(texts: string[]): string[] {
  const same = (text: string): boolean =>
    JSON.stringify(split(text)) === JSON.stringify(splitByOracle(text));
  return texts
    .flatMap((text, i) => (same(text) ? [] : [`text ${i} of ${texts.length}, ${text.slice(-80)}`]))
    .slice(0, 3);
}

describe("splitChain answers the blocks its former pattern answers", () => {
  const certs = ["rsa", "ec", "expired", "rsa", "ec"].map((name) => fx(`${name}-cert.pem`));
  const [one, two] = certs as [string, string];
  const crlf = (text: string): string => text.replace(/\r?\n/g, "\r\n");
  const bundles = certs.map((_, i) => certs.slice(0, i + 1));
  const lastLine = one.lastIndexOf(END);

  it.each([
    ["sound bundles of one to five blocks", bundles.map((b) => b.join(""))],
    ["sound bundles with CRLF line ends", bundles.map((b) => crlf(b.join("")))],
    [
      "blocks with words in front of, between and behind them, and with nothing between",
      bundles.flatMap((b) => [
        `Bag Attributes\n${b.join("subject=CN=x\nissuer=CN=y\n")}the end`,
        crlf(`x\n${b.join("\n\n")}\n-----\n`),
        b.map((block) => block.trim()).join(""),
      ]),
    ],
    [
      "a BEGIN mark without an END, alone, behind blocks and in front of one",
      [BEGIN, BEGIN.repeat(50), one + BEGIN, one + two + BEGIN.repeat(3), BEGIN + one],
    ],
    ["an END mark without a BEGIN", [END, END.repeat(50), END + one, one + END + two, one + END]],
    [
      "nested and repeated marks",
      [
        BEGIN + BEGIN + END + END,
        BEGIN + BEGIN + END + BEGIN + END + END,
        BEGIN + END + BEGIN + END,
        `${BEGIN}\n${one}${END}\n${two}`,
        BEGIN.slice(0, -5) + END,
        BEGIN.slice(0, -1) + END,
      ],
    ],
    [
      "a label that differs between BEGIN and END, or is another's",
      ["X509 CERTIFICATE", "TRUSTED CERTIFICATE", "certificate", "CERTIFICATE REQUEST"].flatMap(
        (label) => [
          one.replace("END CERTIFICATE", `END ${label}`) + two,
          one.replace("BEGIN CERTIFICATE", `BEGIN ${label}`) + two,
          one.replaceAll("CERTIFICATE", label) + two,
          one.replaceAll("CERTIFICATE", label),
        ],
      ),
    ],
    [
      "a block cut at each position of its last line, alone, behind another and in front of it",
      Array.from({ length: END.length + 1 }, (_, i) => one.slice(0, lastLine + i)).flatMap(
        (cut) => [cut, two + cut, cut + two, `${cut}\n${two}`],
      ),
    ],
    ["an empty text and texts without a mark", ["", "\n", "-----", "no pem here"]],
  ])("%s", (_what, texts) => {
    expect(texts.length).toBeGreaterThan(0);
    expect(differing(texts)).toEqual([]);
  });

  it("every text of up to six pieces: the two marks, half of each, a letter and a line feed", () => {
    const pieces = [BEGIN, END, "-----BEGIN ", "CERTIFICATE-----", "x", "\n"];
    let texts = [""];
    let withBlocks = 0;
    for (let length = 1; length <= 6; length += 1) {
      texts = texts.flatMap((text) => pieces.map((piece) => text + piece));
      expect(differing(texts)).toEqual([]);
      withBlocks += texts.filter((text) => splitByOracle(text) !== "no certificate block").length;
    }

    expect(texts).toHaveLength(6 ** 6);
    expect(withBlocks).toBeGreaterThan(10_000);
  });
});

describe("what splitChain costs", () => {
  it("a mebibyte of begin marks without an END is refused within a second: the text is gone through once", async () => {
    const marks = BEGIN.repeat(Math.floor(2 ** 20 / BEGIN.length));
    const from = performance.now();

    const err = await expectVaultError(() => splitChain(marks), ErrorCode.CERT_INVALID);

    expect(performance.now() - from).toBeLessThan(1_000);
    expect(err.message).toBe("Certificate invalid: no certificate block found");
  });
});

describe("assertKeyMatchesCert", () => {
  it("passes on a matching pair and throws on mismatch", () => {
    expect(() => assertKeyMatchesCert(fx("rsa-key.pem"), fx("rsa-cert.pem"))).not.toThrow();
    expect(() => assertKeyMatchesCert(fx("other-key.pem"), fx("rsa-cert.pem"))).toThrow(
      expect.objectContaining({ code: ErrorCode.CERT_PRIVATE_KEY_MISMATCH }),
    );
  });
  it("throws CERT_INVALID on a malformed certificate PEM", () => {
    expect(() => assertKeyMatchesCert(fx("rsa-key.pem"), "not a pem")).toThrow(
      expect.objectContaining({ code: ErrorCode.CERT_INVALID }),
    );
  });
  it("a key whose scalar is longer than its curve is refused as one that does not parse, beside its own certificate", async () => {
    const err = await expectVaultError(
      () => assertKeyMatchesCert(longScalarKey(fx("ec-key.pem")), fx("ec-cert.pem")),
      ErrorCode.CERT_INVALID,
    );
    expect(err.message).toBe("Certificate invalid: private key PEM is not parseable");
  });
  it("keeps an unparseable private key out of the refusal", async () => {
    const marker = "MARKER-4a8d0c3f6e1b9275";
    const privateKeyPem = `-----BEGIN PRIVATE KEY-----\n${marker}\n-----END PRIVATE KEY-----\n`;

    const err = await expectVaultError(
      () => assertKeyMatchesCert(privateKeyPem, fx("rsa-cert.pem")),
      ErrorCode.CERT_INVALID,
    );
    expectAbsent(err.message, marker, "the message");
    expectAbsent(String(err), marker, "String(err)");
    expectAbsent(JSON.stringify(err.details ?? {}), marker, "the details");
    expect(err.message).toContain("private key PEM is not parseable");
  });
});
