import { afterEach, beforeEach, describe, it, expect } from "vitest";
import { ErrorCode } from "@harpoc/shared";
import {
  keyChoice,
  parseAlgorithm,
  parseBits,
  parseCurve,
  parseParameterSet,
  warnFlaggedKey,
} from "./key-algorithm-options.js";
import { expectVaultError } from "@harpoc/test-utils";
import { spyCli, type CliSpies } from "../../__fixtures__/cli-harness.js";

describe("parseAlgorithm", () => {
  it("accepts rsa, ec and ml-dsa", () => {
    expect(parseAlgorithm("rsa")).toBe("rsa");
    expect(parseAlgorithm("ec")).toBe("ec");
    expect(parseAlgorithm("ml-dsa")).toBe("ml-dsa");
  });

  it("refuses anything else with the value list", () => {
    expect(() => parseAlgorithm("dsa")).toThrow(
      'Invalid algorithm "dsa". Must be one of: rsa, ec, ml-dsa.',
    );
  });
});

describe("parseBits", () => {
  it("passes undefined through", () => {
    expect(parseBits(undefined)).toBeUndefined();
  });

  it("accepts 2048, 3072 and 4096", () => {
    expect(parseBits("2048")).toBe(2048);
    expect(parseBits("3072")).toBe(3072);
    expect(parseBits("4096")).toBe(4096);
  });

  it("refuses other sizes", () => {
    expect(() => parseBits("1024")).toThrow(
      'Invalid bits "1024". Must be one of: 2048, 3072, 4096.',
    );
  });

  it.each(["", "0x800", "0xC00", "3072.0", " 3072", "+3072", "3072e0"])(
    "refuses %j",
    async (value) => {
      const err = await expectVaultError(() => parseBits(value), ErrorCode.INVALID_INPUT);
      expect(err.message).toBe(`Invalid bits "${value}". Must be one of: 2048, 3072, 4096.`);
    },
  );
});

describe("parseCurve", () => {
  it("passes undefined through", () => {
    expect(parseCurve(undefined)).toBeUndefined();
  });

  it("accepts P-256 and P-384", () => {
    expect(parseCurve("P-256")).toBe("P-256");
    expect(parseCurve("P-384")).toBe("P-384");
  });

  it("refuses other curves", () => {
    expect(() => parseCurve("P-521")).toThrow(
      'Invalid curve "P-521". Must be one of: P-256, P-384.',
    );
  });
});

describe("parseParameterSet", () => {
  it("passes undefined through", () => {
    expect(parseParameterSet(undefined)).toBeUndefined();
  });

  it("accepts 44, 65 and 87", () => {
    expect(parseParameterSet("44")).toBe(44);
    expect(parseParameterSet("65")).toBe(65);
    expect(parseParameterSet("87")).toBe(87);
  });

  it.each(["66", "", "0x41", "+65", "65.0", " 65", "6.5e1"])("refuses %j", async (value) => {
    const err = await expectVaultError(() => parseParameterSet(value), ErrorCode.INVALID_INPUT);
    expect(err.message).toBe(`Invalid parameter set "${value}". Must be one of: 44, 65, 87.`);
  });
});

describe("keyChoice", () => {
  it("accepts matched pairs and bare algorithms, naming nothing the options did not", () => {
    expect(keyChoice({ algorithm: "rsa", bits: "4096" })).toEqual({
      algorithm: "rsa",
      modulusLength: 4096,
    });
    expect(keyChoice({ algorithm: "ec", curve: "P-384" })).toEqual({
      algorithm: "ec",
      namedCurve: "P-384",
    });
    expect(keyChoice({ algorithm: "ml-dsa", parameterSet: "87" })).toEqual({
      algorithm: "ml-dsa",
      parameterSet: 87,
    });
    expect(keyChoice({ algorithm: "rsa" })).toEqual({ algorithm: "rsa" });
  });

  it("takes only the algorithms it is handed, and names those alone in its refusal", async () => {
    expect(keyChoice({ algorithm: "rsa", bits: "4096" }, ["rsa", "ec"])).toEqual({
      algorithm: "rsa",
      modulusLength: 4096,
    });
    const err = await expectVaultError(
      () => keyChoice({ algorithm: "ml-dsa" }, ["rsa", "ec"]),
      ErrorCode.INVALID_INPUT,
    );
    expect(err.message).toBe('Invalid algorithm "ml-dsa". Must be one of: rsa, ec.');
  });
});

describe("warnFlaggedKey", () => {
  let spies: CliSpies;

  beforeEach(() => {
    spies = spyCli();
  });

  afterEach(() => {
    spies.restore();
  });

  it("names the flagged choice and the default of its algorithm, once, on stderr", () => {
    warnFlaggedKey({ algorithm: "ec", namedCurve: "P-256" });
    warnFlaggedKey({ namedCurve: "P-256" });
    warnFlaggedKey({ algorithm: "rsa", modulusLength: 2048 });
    expect(spies.errorSpy.mock.calls).toEqual([
      ["Warning: EC P-256 is a flagged key type; the default is EC P-384."],
      ["Warning: EC P-256 is a flagged key type; the default is EC P-384."],
      ["Warning: RSA 2048 is a flagged key type; the default is RSA 3072."],
    ]);
    expect(spies.logSpy).toHaveBeenCalledTimes(0);
  });

  it("is silent for every other choice and for each default", () => {
    warnFlaggedKey({});
    warnFlaggedKey({ algorithm: "ec" });
    warnFlaggedKey({ algorithm: "ec", namedCurve: "P-384" });
    warnFlaggedKey({ algorithm: "rsa" });
    warnFlaggedKey({ algorithm: "rsa", modulusLength: 3072 });
    warnFlaggedKey({ algorithm: "rsa", modulusLength: 4096 });
    warnFlaggedKey({ algorithm: "ml-dsa" });
    warnFlaggedKey({ algorithm: "ml-dsa", parameterSet: 44 });
    expect(spies.errorSpy).toHaveBeenCalledTimes(0);
  });
});

describe("the refusals are INVALID_INPUT", () => {
  it.each([
    {
      label: "parseAlgorithm",
      call: () => parseAlgorithm("dsa"),
      message: 'Invalid algorithm "dsa". Must be one of: rsa, ec, ml-dsa.',
    },
    {
      label: "parseBits",
      call: () => parseBits("1024"),
      message: 'Invalid bits "1024". Must be one of: 2048, 3072, 4096.',
    },
    {
      label: "parseCurve",
      call: () => parseCurve("P-521"),
      message: 'Invalid curve "P-521". Must be one of: P-256, P-384.',
    },
    {
      label: "keyChoice with --bits under ec",
      call: () => keyChoice({ algorithm: "ec", bits: "2048" }),
      message: "--bits only applies with --algorithm rsa.",
    },
    {
      label: "keyChoice with --bits under ml-dsa",
      call: () => keyChoice({ algorithm: "ml-dsa", bits: "3072" }),
      message: "--bits only applies with --algorithm rsa.",
    },
    {
      label: "keyChoice with --curve under rsa",
      call: () => keyChoice({ algorithm: "rsa", curve: "P-256" }),
      message: "--curve only applies with --algorithm ec.",
    },
    {
      label: "keyChoice with --curve under ml-dsa",
      call: () => keyChoice({ algorithm: "ml-dsa", curve: "P-384" }),
      message: "--curve only applies with --algorithm ec.",
    },
    {
      label: "keyChoice with --parameter-set under ec",
      call: () => keyChoice({ algorithm: "ec", parameterSet: "65" }),
      message: "--parameter-set only applies with --algorithm ml-dsa.",
    },
    {
      label: "keyChoice with --parameter-set under rsa",
      call: () => keyChoice({ algorithm: "rsa", parameterSet: "65" }),
      message: "--parameter-set only applies with --algorithm ml-dsa.",
    },
  ])("$label", async ({ call, message }) => {
    const err = await expectVaultError(call, ErrorCode.INVALID_INPUT);
    expect(err.message).toBe(message);
  });
});
