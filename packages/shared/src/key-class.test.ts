import { createSecretKey, generateKeyPairSync } from "node:crypto";

import { describe, expect, it } from "vitest";

import { keyAlgorithmLabel, keyClassOf, publicKeyDescriptorOf } from "./key-class.js";
import type { KeyClass, PublicKeyDescriptor } from "./key-class.js";

const KEYS: [PublicKeyDescriptor, string, KeyClass][] = [
  [{ type: "ml-dsa-44" }, "ML-DSA-44", "post-quantum"],
  [{ type: "ml-dsa-65" }, "ML-DSA-65", "post-quantum"],
  [{ type: "ml-dsa-87" }, "ML-DSA-87", "post-quantum"],
  [{ type: "ssh-mldsa44-ed25519" }, "ML-DSA-44 + Ed25519", "post-quantum"],
  [{ type: "ssh-mldsa87-p384" }, "ML-DSA-87 + EC P-384", "post-quantum"],
  [{ type: "ec", curve: "secp384r1" }, "EC P-384", "classical"],
  [{ type: "ec", curve: "secp521r1" }, "EC P-521", "classical"],
  [{ type: "rsa", bits: 3072 }, "RSA 3072", "classical"],
  [{ type: "rsa", bits: 4096 }, "RSA 4096", "classical"],
  [{ type: "rsa-pss", bits: 3072 }, "RSA-PSS 3072", "classical"],
  [{ type: "ec", curve: "prime256v1" }, "EC P-256", "flagged"],
  [{ type: "rsa", bits: 2048 }, "RSA 2048", "flagged"],
  [{ type: "rsa", bits: 3071 }, "RSA 3071", "flagged"],
  [{ type: "rsa" }, "RSA", "flagged"],
  [{ type: "rsa-pss" }, "RSA-PSS", "flagged"],
  [{ type: "ed25519" }, "Ed25519", "flagged"],
  [{ type: "ec", curve: "secp256k1" }, "EC", "flagged"],
  [{ type: "ec" }, "EC", "flagged"],
  [{ type: "x25519" }, "other", "flagged"],
  [{ type: "constructor" }, "other", "flagged"],
];

describe("key class", () => {
  it.each(KEYS)("each key type has its label and its class: %j", (key, label, keyClass) => {
    expect(keyAlgorithmLabel(key)).toBe(label);
    expect(keyClassOf(key)).toBe(keyClass);
  });

  it.each([
    ["prime256v1", "P-256", "nistp256", "EC P-256", "flagged"],
    ["secp384r1", "P-384", "nistp384", "EC P-384", "classical"],
    ["secp521r1", "P-521", "nistp521", "EC P-521", "classical"],
  ])(
    "a curve is read in node's, JOSE's and SSH's spelling: %s, %s, %s",
    (node, jose, ssh, label, keyClass) => {
      const keys = [node, jose, ssh].map((curve) => ({ type: "ec", curve }));
      expect(keys.map(keyAlgorithmLabel)).toEqual([label, label, label]);
      expect(keys.map(keyClassOf)).toEqual([keyClass, keyClass, keyClass]);
    },
  );

  it("a key object of node's is described by its type, its curve and its size", () => {
    const keys = [
      generateKeyPairSync("ml-dsa-65").publicKey,
      generateKeyPairSync("ed25519").publicKey,
      generateKeyPairSync("ec", { namedCurve: "P-384" }).publicKey,
      generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey,
      createSecretKey(Buffer.alloc(32)),
    ];
    expect(keys.map(publicKeyDescriptorOf)).toEqual([
      { type: "ml-dsa-65" },
      { type: "ed25519" },
      { type: "ec", curve: "secp384r1" },
      { type: "rsa", bits: 2048 },
      { type: "other" },
    ]);
  });
});
