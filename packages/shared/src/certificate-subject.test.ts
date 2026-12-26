import { X509Certificate } from "node:crypto";
import { describe, expect, it } from "vitest";

import { certificateSubjectOf } from "./certificate-subject.js";

/*
 * Two fixtures of core/src/__fixtures__/certs, no-subject-cert.pem and ec-cert.pem; the commands
 * that made them stand in core's vault-engine-certs.test.ts. The first one's subject is an empty
 * SEQUENCE.
 */
const NO_SUBJECT = new X509Certificate(`-----BEGIN CERTIFICATE-----
MIICcTCCAVmgAwIBAgIUfylDqa/4XoJSy3Yo8b6idddLoh8wDQYJKoZIhvcNAQEL
BQAwGzEZMBcGA1UEAwwQaGFycG9jLXNlY29uZC1jYTAeFw0yNjEyMjYxNDA3NTNa
Fw0zNjEyMjMxNDA3NTNaMAAwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAARNmsFbKWbQ
o+/T1y9j0rUQMBWwH5el8QaQyJCpJCIkx+o+nNlGZjkvVeLYfqtplhQFQKpEjf4q
Mj4aiFLvDsXlhl4HcT900+rmCbPYj+QCL+Gll9hD0t/QwkE2522OJaajdjB0MB0G
A1UdDgQWBBQcZVLxqEXNYqjg1Watt3Xy+hyF4jAfBgNVHSMEGDAWgBTJNmthtmta
z/Tjy+QHapB2lIrqwDAMBgNVHRMBAf8EAjAAMCQGA1UdEQEB/wQaMBiCFm5vLXN1
YmplY3QuZXhhbXBsZS5jb20wDQYJKoZIhvcNAQELBQADggEBAKjI0hk39rQZSg0a
Mpg8u4jfTsYsB/1XsEVLmn8eWyRXTt9ICtzXUIvsPhoQ0RcDruDJh5kwO8668Ru5
gWDb27JE9R+o4wmNV28gZuysW/F2yV31FBx8490wqay01K/GaH23VpoOCnLNMl3i
r0godmsPDYZ/DrAPyL0ghSL3lO2PskajxlgXMD2MUo7ASY6OJmo3jJINh2z/SYap
fXytSUFyIyuqBT8XhvRIvHrdycT86LzkGCSUxjzZPymmaLN+pVZKGdC1ec+24PE0
3TB8VUZ2c+ooW9lj6HKtema4tHMRNbMf9ruQjXm69EK0tKecubk8aBpCFMD/AwkI
ZAH8KFE=
-----END CERTIFICATE-----`);
const WITH_SUBJECT = new X509Certificate(`-----BEGIN CERTIFICATE-----
MIIBhjCCAS2gAwIBAgIUD3bcpbdroIzl8pIKd1/Io1oh1WUwCgYIKoZIzj0EAwIw
GTEXMBUGA1UEAwwOZWMuZXhhbXBsZS5jb20wHhcNMjYwODE2MTk0NjI0WhcNMzYw
ODEzMTk0NjI0WjAZMRcwFQYDVQQDDA5lYy5leGFtcGxlLmNvbTBZMBMGByqGSM49
AgEGCCqGSM49AwEHA0IABOlCD84MfJciA0mI9zsFQ/2ixfEGG2XxwXw7VGHr3ijc
LR32uvNN3kAK29x7l3/RAC+MwEsD5U3Dz/vdBmsoG6ajUzBRMB0GA1UdDgQWBBSM
Z2eQybvDoT8PBhP0ecmGQ7QGBjAfBgNVHSMEGDAWgBSMZ2eQybvDoT8PBhP0ecmG
Q7QGBjAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0cAMEQCIEDZLoCq5emn
ihDFXUTUPyNcAUhKdELeh9Av0fF8vcXlAiBy/SFCa/6uOpu7X/0HJF5mmRBVO8tn
Mv7UABJ6xu41Ng==
-----END CERTIFICATE-----`);

describe("certificateSubjectOf", () => {
  it.each([
    ["a stand-in of Node 24.19.0's answer", { subject: undefined }],
    ["an empty SEQUENCE", NO_SUBJECT],
  ])(
    "a certificate whose subject getter answers nothing reads as the empty string: %s",
    (_label, certificate) => {
      expect(certificateSubjectOf(certificate)).toBe("");
    },
  );

  it("a certificate with a subject reads as the getter gives it", () => {
    expect(certificateSubjectOf(WITH_SUBJECT)).toBe("CN=ec.example.com");
    expect(certificateSubjectOf({ subject: "CN=web.example.com\nO=Example" })).toBe(
      "CN=web.example.com\nO=Example",
    );
  });
});
