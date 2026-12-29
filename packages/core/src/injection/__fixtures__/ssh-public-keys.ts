import type { SshBootstrapAction, SshBootstrapPolicy } from "@harpoc/shared";

/**
 * Eight public key lines for the ssh bootstrap's rows, made by `ssh-keygen`
 * 10.0p2, the hybrid one by 10.6p2 (the two `sk-` blobs built by hand from a
 * real point), with the SHA-256 fingerprint `ssh-keygen -l -E sha256` prints
 * for each. Public halves only.
 */
export const HOST_KEY =
  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICn+7qKS67vacwftKjgcrwUlmC2TZ6j0dyFpyO5UDiVx";
export const KEY_A =
  "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBCz9X9B5Ls3wqgwaWax6lXZilG0yR+qBdY+tYQpr1fpizTydsdzfyl0ESyVBtR6XYCQum8+x0NktMqPL7ISyqGU=";
export const KEY_ECDSA_384 =
  "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBHMUmaoExpiRETXc3VVrlP2B5QERTZiJLMA+BK4ydD+oiHDrAGcVo51kAns8lQDe2TPYsO5O86k1TEZWzhErJLSZp15Akl3MKPsmvRPcaBeE3K82UepQMc3yh5EorUysfw==";
export const KEY_ECDSA_521 =
  "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAHSVGsJeZAn6x1PBj0c4Pv6E57bBZ/Ph+n3eP2Ajeuxivr1iiS+eT5WnUh2i7ReNJbNfTAjD+OM0PcwwDcp24VM9QEctYRhYEY+UzaxAkAuWWV4tBc5MqTWqzVW7hMSvaYlZKd3mB9gJCIrKP0iQnJAYOckkwTscX3Xu2B56lCF7KtPdw==";
export const KEY_B =
  "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDiRlhkneupuv3jgo1YA59JtrC+7Q9ocZXT54nv4vvv+77sjQ4T/HHrNVmc0ia2WVSMzcUQiBdgrdSYHcUp4P1dlo0Y552j00fGAo1KeQX93kqrQCpIm3QnKeYE4LpWjkdBdKI0xDLiak2HfYfC63uqcz0tNIKO1nQdlETEGe7tSQyVV/2KrIf8fTfRCRzSEXVxb4wgiZmSp4dcBqYYAIYulxSnJQaJr/idz/Md+Adqsz0GQIuspKHhajbpDakIMx+pJYv9LeIyKVFsu0AJMvn+mcz5W5dQpjdd+ECnNj1Kt1+9afM5fXOwakSqPYkX3Z52c9V6Bi4yT4mXIKt5eMrPWkMivj6imynq8WCGWTgZeIH2rFCmfRTiJh4jd70gm7SHCw9As/XER4bcyawV8Wh13sHICyTFpIbtoSHkUFYMJ8fS59ALDICSjypVUL6qUKrhV1lkqfObz4hGJCXk1K2jiE+cuRaq7Bp5qfpmkKMx6KzrdbNeNcSMGV7h+EWTJ9U=";
export const SK_KEY =
  "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIEINLyuDfy3/jy8/r3dZMETntyjcGo9rV7Bi3GNUlp60AAAABHNzaDo=";
export const SK_ECDSA_KEY =
  "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBCz9X9B5Ls3wqgwaWax6lXZilG0yR+qBdY+tYQpr1fpizTydsdzfyl0ESyVBtR6XYCQum8+x0NktMqPL7ISyqGUAAAAEc3NoOg==";
export const KEY_HYBRID =
  "ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVAGLXWOZ9Zy+EYqnXbJLux0UnCFCO1jq7J3laGyObkHNM+84SBiY9wq2EE0dOPzCO/qrZHfOpD+KCm/DUeWbHixNZTSL5OUNehcf48mVAgNHM0IuuOYzge1hGew65IBgIRcxUgOQcUAC6ZbvrvMY0IYZ255sjlimgODoIgvdao5SVQZ3sF3UgmmcUf5DEC6Yn4IvQSdgxk1VyWJHX34eevmGewvt+wTV+Q+SrvSBQuk3XhDkWZkkHbkGeH1RbVUhCB7GrhF1TkEpTnPM4c/ScLTEkLPCItpzg7mKDqPVl8sLfeaX4Vw7zV7Hpu7kMZbnpg2KdK4mcmH1CnYz99pA/zgbDoXXnP1r5b9S5wekSCXLvJ/tRdrnVPLqrwk4EiwIXYiJD5YyS6IxpmpO+T8IwjVYg5CElNz/LpKy2SO/ZvKVVNIrt3capXHBCW8b+fRSWOpmOYR8GpxxbLXSGJwkJFLCtpkMlR2/1LxpFwBVZlouSJn22jVBay10/Or84MTfNClQeF24zscFhecnfVRJm7TuJ+N078+kxpN5RX4SSg7Y3yY8vuf81B+X2KVv1miv07g0LZbwCzEO3LO5w6vZZPRpgb2T42QrxuuLg1LsJY8jgwwiSEgdCcu1d0rFTKBM3vrh/760MBVrCHcJNXn2ONp09uzhiJzeU90RkMexl61JhhIXfKQqgaLaI0cBUFjdkBDZNhBLl0Giu4P5A52e4YKY7IMCaUmWZmuExv0iV1xkQmruObIIbbGaOin6GQbnO4Ty3PbPW6Jaz7bCbhM9nXQ7kIVQJk4ioRhw8ZVQ9mLd5JRoQ57tUPlMbJ+/gc96wT2Nf8DjPTMmZ0QriFg6J6cLhbh6ezfxQXjow6e7WnNkTLV+K/bPk/J2gTOjRTjcSS3GxcDOkMskbHQSzF7QIypfZJclCkBTGQif04AzUdq2P3r9VZzCmZ6IvvL7dc/lzybBnQ5eoO+IU/uTd0VEOUhXoPfpjHrAd5A860vyJNjSYT6LsQKEEBixNHSKiQ6Qm48NkXN4CwWbvRMXTI1XXKuhsXerI16ngbh18dc+gv6lCKAQm22qhswmJEdKVIymOfGbKRwaghSUuZuI/jejtej5V2nOoLGXfpCAl/ynkeFnYqdwmspzBDQ+DVbgoQV0btmiA0PHrkjHYiKjOiY2yOo221RPtqEbShjdd0AyJCd00QgFP1YSawDv93o5vXdetBj6LNCgAx5Pmc6OnaZyveysUZ2+7fdGNl7WYnZzk8nQ92KK1L0urExYa2H5oEgI2cC+5NbAwfwd05+iqvzZMwbgHVWUKLR0B2fYq3DewNMDSVvOQXiL3BaMcpmaEa06oKCsVbDRdKW8LHuGv9uqoY2NTKZhoH/1qzRDuYDtrj6Tf3yYvyDpYzTe9lvg5um8ZrvJ6luA1h97nVt9KyYOIneDU1RLGpg4F8QiWkeu23bHdO/oN0w1eqhVkCW1M0AOpbpJY8MiuLiQArUweJ9SfxSEB4bqfRNIbgn6FvzQ/dwE0yrmIhyF/nJ9rh7zgtcaDBCwiVFzehGiETP0n8YgUwpXnUtMVeD5qNh1ZVJH3hAB6vl5xTnKfJU4Ct9rRp1mnDqU7kN/YuNU5MoEMiMoQcH+xz7xOfnl6cCmhgjMGp3Ar15G/djQ6hN/7s6wN/BSoTFdxQ6ejKNDIgWxCQmPIuVTeL0M3jcG6ILf8AfpVNGEMtxecdvIdnYK4qMXvX1r4T7YNl2jYeJsOh4rUtzKD92gt03RxSSV44e0EYWqTYuAr5NuXJGs4E3iRM+Ssgazq2";

function sshString(bytes: Buffer): Buffer {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(bytes.length);
  return Buffer.concat([length, bytes]);
}

/** A well-formed `ssh-rsa` line of exactly `chars` characters: the type, the exponent 65537 and a modulus that fills the rest. */
export function rsaLineOfLength(chars: number): string {
  const head = Buffer.concat([
    sshString(Buffer.from("ssh-rsa")),
    sshString(Buffer.from([1, 0, 1])),
  ]);
  const modulus = Buffer.alloc(((chars - "ssh-rsa ".length) / 4) * 3 - head.length - 4, 0xa5);
  modulus[0] = 0;
  return `ssh-rsa ${Buffer.concat([head, sshString(modulus)]).toString("base64")}`;
}

export const FP_HOST = "SHA256:dngXInM6F9ixKWjZmnsLT+7TH7k+7qKeHsHP6BtaKS8";
export const FP_A = "SHA256:q8YVFr5esdIRtsv6rByNXElSFad0IqkOijGT0O/PhDE";
export const FP_B = "SHA256:SX8ctW9qqWqHjIMiS8HZyhU9i3Zoky3H/LS59nbEspI";
export const FP_HYBRID = "SHA256:UJ4ADjqw2z3dw/G7NXCWHey14fL4EI2hHryXaRDX2Eo";

/** A bootstrap block over these keys. */
export const BLOCK: SshBootstrapPolicy = {
  host: "h1.example",
  port: 22,
  user: "ubuntu",
  host_keys: [HOST_KEY],
  install_keys: [KEY_A, KEY_B],
  sudoers: true,
};

/** A bootstrap action within that block. */
export const BOOT: SshBootstrapAction = {
  type: "ssh",
  operation: "bootstrap",
  host: "h1.example",
  user: "ubuntu",
  public_key: KEY_A,
};

/** The `secret.use` row form of `BOOT`: context, operation, host, port, user, the key's fingerprint and the sudoers flag. */
export const B0: Readonly<Record<string, unknown>> = {
  context: "ssh",
  operation: "bootstrap",
  host: "h1.example",
  port: 22,
  user: "ubuntu",
  key_fingerprint: FP_A,
  sudoers: false,
};

export const SSH_PUBLIC_KEY_VECTORS: ReadonlyArray<{
  type: string;
  line: string;
  fingerprint: string;
}> = [
  { type: "ssh-ed25519", line: HOST_KEY, fingerprint: FP_HOST },
  { type: "ecdsa-sha2-nistp256", line: KEY_A, fingerprint: FP_A },
  {
    type: "ecdsa-sha2-nistp384",
    line: KEY_ECDSA_384,
    fingerprint: "SHA256:lp2HdVQliN6AxTXSP7UkWcTUfgE6wcFXSnyBMLZAF/E",
  },
  {
    type: "ecdsa-sha2-nistp521",
    line: KEY_ECDSA_521,
    fingerprint: "SHA256:8fUDTL6ACjm39cs6/x0TllrI2ZSKl6lLB0frQ4MRcdA",
  },
  { type: "ssh-rsa", line: KEY_B, fingerprint: FP_B },
  {
    type: "sk-ssh-ed25519@openssh.com",
    line: SK_KEY,
    fingerprint: "SHA256:eT8Dgo9s8NiVYvHjogf1VzPwtrczsCuFhQw7+i71X3w",
  },
  {
    type: "sk-ecdsa-sha2-nistp256@openssh.com",
    line: SK_ECDSA_KEY,
    fingerprint: "SHA256:NmkrZYvoigYefeiHjzW8UpuJD8tWb3fk0lY+dUrjJ8A",
  },
  { type: "ssh-mldsa44-ed25519", line: KEY_HYBRID, fingerprint: FP_HYBRID },
];
