import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/preact";
import { afterEach, describe, expect, it, vi } from "vitest";
import { injectionPolicyInputSchema } from "@harpoc/shared";
import type { ApiClient } from "../api/client";
import { ApiError } from "../api/client";
import { CreateSecretForm, DeleteForm, PolicyEditor, RotateForm } from "./secret-forms";
import { expectAbsent } from "@harpoc/test-utils";

afterEach(cleanup);

/**
 * Each text node's data and each attribute's value as they stand: `innerHTML` writes `<`, `>`,
 * `&` and `"` escaped, so a value that holds one would hide from a search of it.
 */
function domText(): string {
  const parts: string[] = [];
  const walker = document.createTreeWalker(
    document.body,
    NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT,
  );
  for (let node: Node | null = walker.currentNode; node !== null; node = walker.nextNode()) {
    if (node instanceof Text) parts.push(node.data);
    else if (node instanceof Element) {
      for (const attribute of Array.from(node.attributes)) parts.push(attribute.value);
    }
  }
  return parts.join("\n");
}

/** The text is in neither the DOM (attributes included) nor web storage. */
function expectNotExposed(...texts: string[]): void {
  const stored = [window.sessionStorage, window.localStorage]
    .flatMap((store) =>
      Array.from({ length: store.length }, (_, i) => {
        const key = store.key(i);
        return key === null ? "" : `${key}=${store.getItem(key) ?? ""}`;
      }),
    )
    .join("\n");
  for (const text of texts) {
    expectAbsent(domText(), text, "the DOM");
    expectAbsent(stored, text, "storage");
  }
}

// The public key lines of core's injection/__fixtures__/ssh-public-keys.ts (ssh-keygen 10.0p2).
const BOOTSTRAP_HOST_KEY =
  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICn+7qKS67vacwftKjgcrwUlmC2TZ6j0dyFpyO5UDiVx";
const BOOTSTRAP_KEY =
  "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBCz9X9B5Ls3wqgwaWax6lXZilG0yR+qBdY+tYQpr1fpizTydsdzfyl0ESyVBtR6XYCQum8+x0NktMqPL7ISyqGU=";
/** A render field with an entry and an approval: the editor sends it back as it was read. */
const RENDER = {
  entries: [
    {
      name: "env",
      host: "h1.example",
      port: 22,
      user: "deploy",
      path: "/srv/app/.env",
      host_keys: [BOOTSTRAP_HOST_KEY],
      template: "TOKEN={{secret://bot-token}}\n",
    },
  ],
  approvals: [
    {
      key: "0193b1c2-0000-7000-8000-000000000001",
      entry: "env",
      digest: "7c6a834469ef5a6c2a4b422775e89bf38a601de3f618e3615c684734ca914b66",
    },
  ],
};
const NOT_EDITED_CODES = [
  "env_allowlist",
  "response_header_allowlist",
  "smtp_recipient_allowlist",
  "imap_read_only",
  "ssh_bootstrap",
  "render",
  "kept_response_headers",
  "proxy_path_prefix",
];
const NOT_EDITED_TEXT =
  "env_allowlist, response_header_allowlist, smtp_recipient_allowlist, imap_read_only, ssh_bootstrap, render, kept_response_headers and proxy_path_prefix are not editable here and are sent back unchanged.";
const TYPED_VALUE = "s3cret-bytes";
const TYPED_VALUE_B64 = "czNjcmV0LWJ5dGVz";
const NON_LATIN1_VALUE = "pässwörd✓";
const NON_LATIN1_VALUE_B64 = "cMOkc3N3w7ZyZOKckw==";
const PEM_LABEL = "BEGIN KEY";
const LOADED_PEM = `-----${PEM_LABEL}-----\nline2\n-----END KEY-----`;
const LOADED_PEM_B64 = "LS0tLS1CRUdJTiBLRVktLS0tLQpsaW5lMgotLS0tLUVORCBLRVktLS0tLQ==";
const FILE_VALUE = "from-file";
const RETYPED_VALUE = "typed";
const RETYPED_VALUE_B64 = "dHlwZWQ=";
const ROTATED_VALUE = "v2-bytes";
const ROTATED_VALUE_B64 = "djItYnl0ZXM=";

/** What the create route answers (201) — not a SecretInfo. */
const created = { handle: "secret://n1", status: "created", message: "Secret created" };

const valueInput = () => screen.getByLabelText(/Value/) as HTMLInputElement;

describe("CreateSecretForm", () => {
  it("creates a secret, clears the value field, never echoes the value", async () => {
    const create = vi.fn().mockResolvedValue(created);
    const onDone = vi.fn();
    render(
      <CreateSecretForm api={{ createSecret: create } as unknown as ApiClient} onDone={onDone} />,
    );
    fireEvent.input(screen.getByLabelText(/Name/), { target: { value: "n1" } });
    fireEvent.input(valueInput(), { target: { value: TYPED_VALUE } });
    fireEvent.submit(screen.getByRole("button", { name: "Create secret" }));
    await waitFor(() => expect(create).toHaveBeenCalled());
    const body = create.mock.calls[0]?.[0] as Record<string, unknown>;
    expect(body["name"]).toBe("n1");
    expect(body["type"]).toBe("api_key");
    // The wire takes base64, and the plaintext must not reach the request at all.
    expect(body["value"]).toBe(TYPED_VALUE_B64);
    await waitFor(() => expect(valueInput().value).toBe(""));
    expectNotExposed(TYPED_VALUE, TYPED_VALUE_B64);
    expect(onDone).toHaveBeenCalled();
  });

  it("keeps the value input write-only", () => {
    render(
      <CreateSecretForm api={{ createSecret: vi.fn() } as unknown as ApiClient} onDone={vi.fn()} />,
    );
    expect(valueInput().type).toBe("password");
    expect(valueInput().getAttribute("autocomplete")).toBe("off");
  });

  it("encodes a value bare btoa would reject", async () => {
    const create = vi.fn().mockResolvedValue(created);
    render(
      <CreateSecretForm api={{ createSecret: create } as unknown as ApiClient} onDone={vi.fn()} />,
    );
    fireEvent.input(screen.getByLabelText(/Name/), { target: { value: "n1" } });
    fireEvent.input(valueInput(), { target: { value: NON_LATIN1_VALUE } });
    fireEvent.submit(screen.getByRole("button", { name: "Create secret" }));
    await waitFor(() => expect(create).toHaveBeenCalled());
    expect((create.mock.calls[0]?.[0] as Record<string, unknown>)["value"]).toBe(
      NON_LATIN1_VALUE_B64,
    );
  });

  it("omits value and project when they are blank (PENDING secret)", async () => {
    const create = vi.fn().mockResolvedValue(created);
    render(
      <CreateSecretForm api={{ createSecret: create } as unknown as ApiClient} onDone={vi.fn()} />,
    );
    fireEvent.input(screen.getByLabelText(/Name/), { target: { value: "n1" } });
    fireEvent.submit(screen.getByRole("button", { name: "Create secret" }));
    await waitFor(() => expect(create).toHaveBeenCalled());
    const body = create.mock.calls[0]?.[0] as Record<string, unknown>;
    expect("value" in body).toBe(false);
    expect("project" in body).toBe(false);
  });

  it("sends the project when one is given", async () => {
    const create = vi.fn().mockResolvedValue(created);
    render(
      <CreateSecretForm api={{ createSecret: create } as unknown as ApiClient} onDone={vi.fn()} />,
    );
    fireEvent.input(screen.getByLabelText(/Name/), { target: { value: "n1" } });
    fireEvent.input(screen.getByLabelText(/Project/), { target: { value: "myproj" } });
    fireEvent.submit(screen.getByRole("button", { name: "Create secret" }));
    await waitFor(() => expect(create).toHaveBeenCalled());
    expect((create.mock.calls[0]?.[0] as Record<string, unknown>)["project"]).toBe("myproj");
  });

  it("reads a file into the write-only value without echoing it or losing its newlines", async () => {
    const create = vi.fn().mockResolvedValue(created);
    render(
      <CreateSecretForm api={{ createSecret: create } as unknown as ApiClient} onDone={vi.fn()} />,
    );
    fireEvent.change(screen.getByLabelText(/Load from file/), {
      target: { files: [new File([LOADED_PEM], "key.pem", { type: "text/plain" })] },
    });
    await waitFor(() => expect(screen.getByText(/key\.pem/)).toBeTruthy());
    expectNotExposed(PEM_LABEL);
    // A single-line input applies the HTML value-sanitization algorithm and
    // strips newlines, which would silently flatten a PEM into one unusable
    // line — so the file's text is held in state and the typed field steps
    // aside rather than displaying (and mangling) it.
    expect(valueInput().value).toBe("");
    expect(valueInput().disabled).toBe(true);

    fireEvent.input(screen.getByLabelText(/Name/), { target: { value: "n1" } });
    fireEvent.submit(screen.getByRole("button", { name: "Create secret" }));
    await waitFor(() => expect(create).toHaveBeenCalled());
    expect((create.mock.calls[0]?.[0] as Record<string, unknown>)["value"]).toBe(LOADED_PEM_B64);
    // Nothing of the file survives the submit — not the text, not the name.
    await waitFor(() => expect(screen.queryByText(/key\.pem/)).toBeNull());
    expect(valueInput().disabled).toBe(false);
  });

  it("returns the typed field when a loaded file is cleared", async () => {
    const create = vi.fn().mockResolvedValue(created);
    render(
      <CreateSecretForm api={{ createSecret: create } as unknown as ApiClient} onDone={vi.fn()} />,
    );
    fireEvent.change(screen.getByLabelText(/Load from file/), {
      target: { files: [new File([FILE_VALUE], "key.pem", { type: "text/plain" })] },
    });
    await waitFor(() => expect(valueInput().disabled).toBe(true));
    fireEvent.click(screen.getByRole("button", { name: "Clear file" }));
    expect(valueInput().disabled).toBe(false);

    fireEvent.input(screen.getByLabelText(/Name/), { target: { value: "n1" } });
    fireEvent.input(valueInput(), { target: { value: RETYPED_VALUE } });
    fireEvent.submit(screen.getByRole("button", { name: "Create secret" }));
    await waitFor(() => expect(create).toHaveBeenCalled());
    expect((create.mock.calls[0]?.[0] as Record<string, unknown>)["value"]).toBe(RETYPED_VALUE_B64);
  });

  it("renders the refusal and does not report done", async () => {
    const create = vi.fn().mockRejectedValue(new ApiError(400, "INVALID_INPUT", "Invalid name"));
    const onDone = vi.fn();
    render(
      <CreateSecretForm api={{ createSecret: create } as unknown as ApiClient} onDone={onDone} />,
    );
    fireEvent.input(screen.getByLabelText(/Name/), { target: { value: "bad name" } });
    fireEvent.input(valueInput(), { target: { value: TYPED_VALUE } });
    fireEvent.submit(screen.getByRole("button", { name: "Create secret" }));
    await waitFor(() => expect(screen.getByText("Invalid name")).toBeTruthy());
    expectNotExposed(TYPED_VALUE);
    expect(document.querySelector(".error-text")?.textContent).toBe("Invalid name");
    expect(onDone).toHaveBeenCalledTimes(0);
  });
});

describe("RotateForm", () => {
  const newValue = () => screen.getByLabelText(/New value/) as HTMLInputElement;

  it("submits write-only and clears the value", async () => {
    const rotate = vi.fn().mockResolvedValue({});
    render(
      <RotateForm
        api={{ rotateSecret: rotate } as unknown as ApiClient}
        handle="k1"
        onDone={vi.fn()}
      />,
    );
    fireEvent.input(newValue(), { target: { value: ROTATED_VALUE } });
    fireEvent.submit(screen.getByRole("button", { name: "Rotate" }));
    // base64 on the wire — the rotate route parses `value` with the same
    // base64-validated schema the create route uses.
    await waitFor(() => expect(rotate).toHaveBeenCalledWith("k1", ROTATED_VALUE_B64));
    await waitFor(() => expect(newValue().value).toBe(""));
    expectNotExposed(ROTATED_VALUE);
    expect(newValue().type).toBe("password");
    expect(newValue().getAttribute("autocomplete")).toBe("off");
  });

  it("encodes a non-Latin1 value as UTF-8 base64", async () => {
    const rotate = vi.fn().mockResolvedValue({});
    render(
      <RotateForm
        api={{ rotateSecret: rotate } as unknown as ApiClient}
        handle="k1"
        onDone={vi.fn()}
      />,
    );
    fireEvent.input(newValue(), { target: { value: NON_LATIN1_VALUE } });
    fireEvent.submit(screen.getByRole("button", { name: "Rotate" }));
    await waitFor(() => expect(rotate).toHaveBeenCalledWith("k1", NON_LATIN1_VALUE_B64));
  });

  it("refuses to rotate to an empty value", () => {
    // The API refuses an empty value too (400, SCHEMA_VALIDATION_ERROR); the
    // form disables Rotate so it never sends one.
    render(
      <RotateForm
        api={{ rotateSecret: vi.fn() } as unknown as ApiClient}
        handle="k1"
        onDone={vi.fn()}
      />,
    );
    expect((screen.getByRole("button", { name: "Rotate" }) as HTMLButtonElement).disabled).toBe(
      true,
    );
    fireEvent.input(newValue(), { target: { value: ROTATED_VALUE } });
    expect((screen.getByRole("button", { name: "Rotate" }) as HTMLButtonElement).disabled).toBe(
      false,
    );
  });

  it("keeps the typed value and reports the refusal when the rotate fails", async () => {
    const rotate = vi.fn().mockRejectedValue(new ApiError(403, "ACCESS_DENIED", "nope"));
    const onDone = vi.fn();
    render(
      <RotateForm
        api={{ rotateSecret: rotate } as unknown as ApiClient}
        handle="k1"
        onDone={onDone}
      />,
    );
    fireEvent.input(newValue(), { target: { value: ROTATED_VALUE } });
    fireEvent.submit(screen.getByRole("button", { name: "Rotate" }));
    await waitFor(() => expect(screen.getByText("nope")).toBeTruthy());
    expect(newValue().value).toBe(ROTATED_VALUE);
    expect(onDone).toHaveBeenCalledTimes(0);
  });
});

describe("DeleteForm", () => {
  it("requires the typed name to match before deleting", async () => {
    const del = vi.fn().mockResolvedValue(undefined);
    render(
      <DeleteForm
        api={{ deleteSecret: del } as unknown as ApiClient}
        handle="k1"
        secretName="k1"
        onDone={vi.fn()}
      />,
    );
    const button = screen.getByRole("button", { name: "Delete secret" }) as HTMLButtonElement;
    expect(button.disabled).toBe(true);
    fireEvent.input(screen.getByLabelText(/Type the name/), { target: { value: "wrong" } });
    expect(button.disabled).toBe(true);
    fireEvent.input(screen.getByLabelText(/Type the name/), { target: { value: "k1" } });
    expect(button.disabled).toBe(false);
    fireEvent.submit(button);
    await waitFor(() => expect(del).toHaveBeenCalledWith("k1"));
  });

  it("confirms against the name, not the project-scoped handle", async () => {
    const del = vi.fn().mockResolvedValue(undefined);
    const onDone = vi.fn();
    render(
      <DeleteForm
        api={{ deleteSecret: del } as unknown as ApiClient}
        handle="myproj/k1"
        secretName="k1"
        onDone={onDone}
      />,
    );
    fireEvent.input(screen.getByLabelText(/Type the name/), { target: { value: "k1" } });
    fireEvent.submit(screen.getByRole("button", { name: "Delete secret" }));
    await waitFor(() => expect(del).toHaveBeenCalledWith("myproj/k1"));
    await waitFor(() => expect(onDone).toHaveBeenCalled());
  });

  it("renders the refusal", async () => {
    const del = vi.fn().mockRejectedValue(new ApiError(410, "SECRET_REVOKED", "already revoked"));
    render(
      <DeleteForm
        api={{ deleteSecret: del } as unknown as ApiClient}
        handle="k1"
        secretName="k1"
        onDone={vi.fn()}
      />,
    );
    fireEvent.input(screen.getByLabelText(/Type the name/), { target: { value: "k1" } });
    fireEvent.submit(screen.getByRole("button", { name: "Delete secret" }));
    await waitFor(() => expect(screen.getByText("already revoked")).toBeTruthy());
  });
});

describe("PolicyEditor", () => {
  it("submits the whole policy with acknowledge_interpreters when checked", async () => {
    const put = vi.fn().mockResolvedValue(undefined);
    render(
      <PolicyEditor
        api={{ putInjectionPolicy: put } as unknown as ApiClient}
        handle="k1"
        initial={{ response_mode: "filtered" }}
        onDone={vi.fn()}
      />,
    );
    fireEvent.click(screen.getByLabelText(/Acknowledge/));
    fireEvent.submit(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(put).toHaveBeenCalled());
    expect(put.mock.calls[0]?.[0]).toBe("k1");
    const body = put.mock.calls[0]?.[1] as Record<string, unknown>;
    expect(body["acknowledge_interpreters"]).toBe(true);
    expect(body["response_mode"]).toBe("filtered");
    // Whole-policy PUT: every list the editor owns travels, empty or not.
    expect(body["url_allowlist"]).toEqual([]);
    expect(body["command_allowlist"]).toEqual([]);
    expect(body["host_allowlist"]).toEqual([]);
    expect(body["network_isolation"]).toBe(false);
    expect(body["fs_isolation"]).toBe(false);
  });

  it("unticks the acknowledgement after a successful save", async () => {
    // The waiver is a per-operation audited decision everywhere else (a CLI
    // flag per invocation, a request field per REST call). The editor now
    // survives a save, so a box left ticked would acknowledge the NEXT
    // interpreter addition without anyone deciding to.
    const put = vi.fn().mockResolvedValue(undefined);
    render(
      <PolicyEditor
        api={{ putInjectionPolicy: put } as unknown as ApiClient}
        handle="k1"
        initial={{}}
        onDone={vi.fn()}
      />,
    );
    const ack = () => screen.getByLabelText(/Acknowledge/) as HTMLInputElement;
    fireEvent.click(ack());
    fireEvent.submit(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(put).toHaveBeenCalledTimes(1));
    expect((put.mock.calls[0]?.[1] as Record<string, unknown>)["acknowledge_interpreters"]).toBe(
      true,
    );

    await waitFor(() => expect(ack().checked).toBe(false));
    fireEvent.submit(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(put).toHaveBeenCalledTimes(2));
    expect("acknowledge_interpreters" in (put.mock.calls[1]?.[1] as object)).toBe(false);
  });

  it("keeps the acknowledgement ticked when the save was refused", async () => {
    // Only success consumes the decision — a refused save is one the operator
    // is about to retry, and re-ticking a box they never got value from is
    // friction, not a decision.
    const put = vi.fn().mockRejectedValue(new ApiError(403, "ACCESS_DENIED", "nope"));
    render(
      <PolicyEditor
        api={{ putInjectionPolicy: put } as unknown as ApiClient}
        handle="k1"
        initial={{}}
        onDone={vi.fn()}
      />,
    );
    fireEvent.click(screen.getByLabelText(/Acknowledge/));
    fireEvent.submit(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(screen.getByText("nope")).toBeTruthy());
    expect((screen.getByLabelText(/Acknowledge/) as HTMLInputElement).checked).toBe(true);
  });

  it("omits the acknowledgement when the box is not ticked", async () => {
    const put = vi.fn().mockResolvedValue(undefined);
    const onDone = vi.fn();
    render(
      <PolicyEditor
        api={{ putInjectionPolicy: put } as unknown as ApiClient}
        handle="k1"
        initial={{}}
        onDone={onDone}
      />,
    );
    fireEvent.submit(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(put).toHaveBeenCalled());
    expect("acknowledge_interpreters" in (put.mock.calls[0]?.[1] as object)).toBe(false);
    await waitFor(() => expect(onDone).toHaveBeenCalled());
  });

  it("edits the lists as comma-separated text and the toggles as booleans", async () => {
    const put = vi.fn().mockResolvedValue(undefined);
    render(
      <PolicyEditor
        api={{ putInjectionPolicy: put } as unknown as ApiClient}
        handle="k1"
        initial={{ url_allowlist: ["a"], response_mode: "filtered" }}
        onDone={vi.fn()}
      />,
    );
    // The stored list arrives in the field rather than silently vanishing on save.
    expect((screen.getByLabelText(/URL allowlist/) as HTMLInputElement).value).toBe("a");
    fireEvent.input(screen.getByLabelText(/Command allowlist/), {
      target: { value: "/usr/bin/git, /bin/sh ," },
    });
    fireEvent.input(screen.getByLabelText(/Host allowlist/), { target: { value: "db.internal" } });
    fireEvent.change(screen.getByLabelText(/Response mode/), { target: { value: "status_only" } });
    fireEvent.click(screen.getByLabelText(/Network isolation/));
    fireEvent.click(screen.getByLabelText(/Filesystem isolation/));
    fireEvent.submit(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(put).toHaveBeenCalled());
    const body = put.mock.calls[0]?.[1] as Record<string, unknown>;
    expect(body["url_allowlist"]).toEqual(["a"]);
    expect(body["command_allowlist"]).toEqual(["/usr/bin/git", "/bin/sh"]);
    expect(body["host_allowlist"]).toEqual(["db.internal"]);
    expect(body["response_mode"]).toBe("status_only");
    expect(body["network_isolation"]).toBe(true);
    expect(body["fs_isolation"]).toBe(true);
  });

  it("resubmits the fields it does not edit rather than resetting them", async () => {
    // PUT replaces the whole policy, so a field the editor has no input for
    // would be wiped by a save that merely omitted it.
    const put = vi.fn().mockResolvedValue(undefined);
    render(
      <PolicyEditor
        api={{ putInjectionPolicy: put } as unknown as ApiClient}
        handle="k1"
        initial={{ env_allowlist: ["CI"], response_header_allowlist: ["x-request-id"] }}
        onDone={vi.fn()}
      />,
    );
    fireEvent.submit(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(put).toHaveBeenCalled());
    const body = put.mock.calls[0]?.[1] as Record<string, unknown>;
    expect(body["env_allowlist"]).toEqual(["CI"]);
    expect(body["response_header_allowlist"]).toEqual(["x-request-id"]);
  });

  it("resubmits the mail policy fields it does not edit (a PUT replaces the whole policy)", async () => {
    const put = vi.fn().mockResolvedValue(undefined);
    render(
      <PolicyEditor
        api={{ putInjectionPolicy: put } as unknown as ApiClient}
        handle="k1"
        initial={{ smtp_recipient_allowlist: ["*@corp.example"], imap_read_only: true }}
        onDone={vi.fn()}
      />,
    );
    fireEvent.submit(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(put).toHaveBeenCalled());
    const body = put.mock.calls[0]?.[1] as Record<string, unknown>;
    expect(body["smtp_recipient_allowlist"]).toEqual(["*@corp.example"]);
    expect(body["imap_read_only"]).toBe(true);
  });

  it("edits strict_tree_exit as a checkbox and sends it on save", async () => {
    const put = vi.fn().mockResolvedValue(undefined);
    render(
      <PolicyEditor
        api={{ putInjectionPolicy: put } as unknown as ApiClient}
        handle="k1"
        initial={{ strict_tree_exit: false }}
        onDone={vi.fn()}
      />,
    );
    const box = screen.getByLabelText(/Strict tree exit/) as HTMLInputElement;
    expect(box.checked).toBe(false);
    fireEvent.click(box);
    fireEvent.submit(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(put).toHaveBeenCalled());
    expect((put.mock.calls[0]?.[1] as Record<string, unknown>)["strict_tree_exit"]).toBe(true);
  });

  it("the strict tree exit's label names what escapes it on POSIX", () => {
    render(<PolicyEditor api={{} as ApiClient} handle="k1" initial={{}} onDone={vi.fn()} />);
    const label = screen.getByLabelText(/Strict tree exit/).closest("label") as HTMLElement;
    expect((label.textContent as string).replace(/\s+/g, " ").trim()).toMatch(
      /; POSIX: the process group killed after the child exits, which a descendant that called setsid and what sudo, doas or su runs under another account escape\)$/,
    );
  });

  it("edits proxy as a checkbox from the stored value and sends it in the whole policy", async () => {
    const put = vi.fn().mockResolvedValue(undefined);
    render(
      <PolicyEditor
        api={{ putInjectionPolicy: put } as unknown as ApiClient}
        handle="k1"
        initial={{ url_allowlist: ["https://api.github.com/*"], proxy: true }}
        onDone={vi.fn()}
      />,
    );
    const box = screen.getByLabelText(/Egress proxy/) as HTMLInputElement;
    expect(box.checked).toBe(true);
    fireEvent.click(box);
    fireEvent.submit(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(put).toHaveBeenCalled());
    expect(put.mock.calls[0]).toEqual([
      "k1",
      {
        url_allowlist: ["https://api.github.com/*"],
        command_allowlist: [],
        host_allowlist: [],
        env_allowlist: [],
        response_header_allowlist: [],
        smtp_recipient_allowlist: [],
        imap_read_only: false,
        response_mode: "filtered",
        network_isolation: false,
        fs_isolation: false,
        strict_tree_exit: false,
        proxy: false,
        ssh_agent_socket: false,
        local_dirs: [],
        ssh_bootstrap: null,
        render: { entries: [], approvals: [] },
        kept_response_headers: [],
        proxy_path_prefix: null,
        pq_key_exchange: false,
      },
    ]);
  });

  it("an absent proxy reads as unchecked and is saved as false", async () => {
    const put = vi.fn().mockResolvedValue(undefined);
    render(
      <PolicyEditor
        api={{ putInjectionPolicy: put } as unknown as ApiClient}
        handle="k1"
        initial={{}}
        onDone={vi.fn()}
      />,
    );
    const box = screen.getByLabelText(/Egress proxy/) as HTMLInputElement;
    expect(box.checked).toBe(false);
    fireEvent.submit(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(put).toHaveBeenCalled());
    expect((put.mock.calls[0]?.[1] as Record<string, unknown>)["proxy"]).toBe(false);
  });

  it("edits ssh_agent_socket as a checkbox from the stored value and sends it in the whole policy", async () => {
    const put = vi.fn().mockResolvedValue(undefined);
    render(
      <PolicyEditor
        api={{ putInjectionPolicy: put } as unknown as ApiClient}
        handle="k1"
        initial={{ host_allowlist: ["github.com"], ssh_agent_socket: true }}
        onDone={vi.fn()}
      />,
    );
    const box = screen.getByLabelText(/Agent socket/) as HTMLInputElement;
    expect(box.checked).toBe(true);
    fireEvent.click(box);
    fireEvent.submit(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(put).toHaveBeenCalled());
    expect(put.mock.calls[0]).toEqual([
      "k1",
      {
        url_allowlist: [],
        command_allowlist: [],
        host_allowlist: ["github.com"],
        env_allowlist: [],
        response_header_allowlist: [],
        smtp_recipient_allowlist: [],
        imap_read_only: false,
        response_mode: "filtered",
        network_isolation: false,
        fs_isolation: false,
        strict_tree_exit: false,
        proxy: false,
        ssh_agent_socket: false,
        local_dirs: [],
        ssh_bootstrap: null,
        render: { entries: [], approvals: [] },
        kept_response_headers: [],
        proxy_path_prefix: null,
        pq_key_exchange: false,
      },
    ]);
  });

  it("an absent ssh_agent_socket reads as unchecked and is saved as false", async () => {
    const put = vi.fn().mockResolvedValue(undefined);
    render(
      <PolicyEditor
        api={{ putInjectionPolicy: put } as unknown as ApiClient}
        handle="k1"
        initial={{}}
        onDone={vi.fn()}
      />,
    );
    const box = screen.getByLabelText(/Agent socket/) as HTMLInputElement;
    expect(box.checked).toBe(false);
    fireEvent.submit(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(put).toHaveBeenCalled());
    expect((put.mock.calls[0]?.[1] as Record<string, unknown>)["ssh_agent_socket"]).toBe(false);
  });

  it("edits pq_key_exchange as a checkbox: the ticked box sends true in the whole policy", async () => {
    const put = vi.fn().mockResolvedValue(undefined);
    render(
      <PolicyEditor
        api={{ putInjectionPolicy: put } as unknown as ApiClient}
        handle="k1"
        initial={{ url_allowlist: ["https://api.github.com/*"], pq_key_exchange: false }}
        onDone={vi.fn()}
      />,
    );
    const box = screen.getByLabelText(/Post-quantum key exchange/) as HTMLInputElement;
    expect(box.checked).toBe(false);
    fireEvent.click(box);
    fireEvent.submit(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(put).toHaveBeenCalled());
    expect(put.mock.calls[0]).toEqual([
      "k1",
      {
        url_allowlist: ["https://api.github.com/*"],
        command_allowlist: [],
        host_allowlist: [],
        env_allowlist: [],
        response_header_allowlist: [],
        smtp_recipient_allowlist: [],
        imap_read_only: false,
        response_mode: "filtered",
        network_isolation: false,
        fs_isolation: false,
        strict_tree_exit: false,
        proxy: false,
        ssh_agent_socket: false,
        local_dirs: [],
        ssh_bootstrap: null,
        render: { entries: [], approvals: [] },
        kept_response_headers: [],
        proxy_path_prefix: null,
        pq_key_exchange: true,
      },
    ]);
  });

  it.each([true, false])(
    "an untouched pq_key_exchange goes back as it was stored: %s",
    async (stored) => {
      const put = vi.fn().mockResolvedValue(undefined);
      render(
        <PolicyEditor
          api={{ putInjectionPolicy: put } as unknown as ApiClient}
          handle="k1"
          initial={{ pq_key_exchange: stored }}
          onDone={vi.fn()}
        />,
      );
      const box = screen.getByLabelText(/Post-quantum key exchange/) as HTMLInputElement;
      expect(box.checked).toBe(stored);
      fireEvent.submit(screen.getByRole("button", { name: "Save policy" }));
      await waitFor(() => expect(put).toHaveBeenCalled());
      expect((put.mock.calls[0]?.[1] as Record<string, unknown>)["pq_key_exchange"]).toBe(stored);
    },
  );

  it("the unticked box removes a stored pq_key_exchange, and an absent one is saved as false", async () => {
    for (const initial of [{ pq_key_exchange: true }, {}]) {
      const put = vi.fn().mockResolvedValue(undefined);
      const { unmount } = render(
        <PolicyEditor
          api={{ putInjectionPolicy: put } as unknown as ApiClient}
          handle="k1"
          initial={initial}
          onDone={vi.fn()}
        />,
      );
      const box = screen.getByLabelText(/Post-quantum key exchange/) as HTMLInputElement;
      if (box.checked) fireEvent.click(box);
      fireEvent.submit(screen.getByRole("button", { name: "Save policy" }));
      await waitFor(() => expect(put).toHaveBeenCalled());
      expect((put.mock.calls[0]?.[1] as Record<string, unknown>)["pq_key_exchange"]).toBe(false);
      unmount();
    }
  });

  it("a directory that holds a comma is sent whole", async () => {
    const put = vi.fn().mockResolvedValue(undefined);
    render(
      <PolicyEditor
        api={{ putInjectionPolicy: put } as unknown as ApiClient}
        handle="k1"
        initial={{}}
        onDone={vi.fn()}
      />,
    );
    const area = screen.getByLabelText(/Local directories/) as HTMLTextAreaElement;
    expect(area.tagName).toBe("TEXTAREA");
    fireEvent.input(area, { target: { value: "/srv/a,b\n\n/srv/c\n" } });
    fireEvent.submit(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(put).toHaveBeenCalled());
    expect((put.mock.calls[0]?.[1] as Record<string, unknown>)["local_dirs"]).toEqual([
      "/srv/a,b",
      "/srv/c",
    ]);
  });

  it("a directory is sent as typed", async () => {
    const put = vi.fn().mockResolvedValue(undefined);
    render(
      <PolicyEditor
        api={{ putInjectionPolicy: put } as unknown as ApiClient}
        handle="k1"
        initial={{}}
        onDone={vi.fn()}
      />,
    );
    const area = screen.getByLabelText(/Local directories/) as HTMLTextAreaElement;
    fireEvent.input(area, { target: { value: "/srv/out \n/srv/in\n \n/srv/last\r" } });
    fireEvent.submit(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(put).toHaveBeenCalled());
    expect((put.mock.calls[0]?.[1] as Record<string, unknown>)["local_dirs"]).toEqual([
      "/srv/out ",
      "/srv/in",
      "/srv/last",
    ]);
  });

  it("an editor that was not touched sends the stored directories back", async () => {
    const put = vi.fn().mockResolvedValue(undefined);
    render(
      <PolicyEditor
        api={{ putInjectionPolicy: put } as unknown as ApiClient}
        handle="k1"
        initial={{ local_dirs: ["/srv/out", "C:\\data"] }}
        onDone={vi.fn()}
      />,
    );
    fireEvent.submit(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(put).toHaveBeenCalled());
    expect((put.mock.calls[0]?.[1] as Record<string, unknown>)["local_dirs"]).toEqual([
      "/srv/out",
      "C:\\data",
    ]);
  });

  it("sends a stored bootstrap block back unchanged and says it is not edited here", async () => {
    const block = {
      host: "h1.example",
      port: 2222,
      user: "ubuntu",
      host_keys: [BOOTSTRAP_HOST_KEY],
      install_keys: [BOOTSTRAP_KEY],
      sudoers: true,
    };
    const put = vi.fn().mockResolvedValue(undefined);
    render(
      <PolicyEditor
        api={{ putInjectionPolicy: put } as unknown as ApiClient}
        handle="k1"
        initial={{ ssh_bootstrap: block }}
        onDone={vi.fn()}
      />,
    );
    const note = screen.getByText(/are not editable here/);
    expect(Array.from(note.querySelectorAll("code"), (code) => code.textContent)).toEqual(
      NOT_EDITED_CODES,
    );
    expect((note.textContent as string).replace(/\s+/g, " ").trim()).toBe(NOT_EDITED_TEXT);
    fireEvent.submit(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(put).toHaveBeenCalled());
    expect((put.mock.calls[0]?.[1] as Record<string, unknown>)["ssh_bootstrap"]).toEqual(block);
  });

  it("sends stored render entries and approvals back unchanged and says they are not edited here", async () => {
    const put = vi.fn().mockResolvedValue(undefined);
    render(
      <PolicyEditor
        api={{ putInjectionPolicy: put } as unknown as ApiClient}
        handle="k1"
        initial={{ render: RENDER }}
        onDone={vi.fn()}
      />,
    );
    const note = screen.getByText(/are not editable here/);
    expect(Array.from(note.querySelectorAll("code"), (code) => code.textContent)).toEqual(
      NOT_EDITED_CODES,
    );
    expect((note.textContent as string).replace(/\s+/g, " ").trim()).toBe(NOT_EDITED_TEXT);
    fireEvent.submit(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(put).toHaveBeenCalled());
    expect((put.mock.calls[0]?.[1] as Record<string, unknown>)["render"]).toEqual(RENDER);
  });

  it("sends stored kept_response_headers and proxy_path_prefix back unchanged, and their defaults where none was read", async () => {
    const put = vi.fn().mockResolvedValue(undefined);
    const { unmount } = render(
      <PolicyEditor
        api={{ putInjectionPolicy: put } as unknown as ApiClient}
        handle="k1"
        initial={{ kept_response_headers: ["x-ratelimit-*"], proxy_path_prefix: "bot" }}
        onDone={vi.fn()}
      />,
    );
    fireEvent.submit(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(put).toHaveBeenCalledTimes(1));
    const stored = put.mock.calls[0]?.[1] as Record<string, unknown>;
    expect(stored["kept_response_headers"]).toEqual(["x-ratelimit-*"]);
    expect(stored["proxy_path_prefix"]).toBe("bot");
    unmount();

    render(
      <PolicyEditor
        api={{ putInjectionPolicy: put } as unknown as ApiClient}
        handle="k1"
        initial={{}}
        onDone={vi.fn()}
      />,
    );
    fireEvent.submit(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(put).toHaveBeenCalledTimes(2));
    const defaults = put.mock.calls[1]?.[1] as Record<string, unknown>;
    expect(defaults["kept_response_headers"]).toEqual([]);
    expect(defaults["proxy_path_prefix"]).toBeNull();
  });

  it("sends every injectionPolicyInputSchema key on save (drift pin)", async () => {
    const put = vi.fn().mockResolvedValue(undefined);
    render(
      <PolicyEditor
        api={{ putInjectionPolicy: put } as unknown as ApiClient}
        handle="k1"
        initial={{}}
        onDone={vi.fn()}
      />,
    );
    fireEvent.submit(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(put).toHaveBeenCalled());
    const body = put.mock.calls[0]?.[1] as Record<string, unknown>;
    for (const key of Object.keys(injectionPolicyInputSchema.shape)) {
      expect(body, key).toHaveProperty(key);
    }
  });

  it("says out loud that saving replaces the whole policy", () => {
    render(
      <PolicyEditor
        api={{ putInjectionPolicy: vi.fn() } as unknown as ApiClient}
        handle="k1"
        initial={{}}
        onDone={vi.fn()}
      />,
    );
    expect(screen.getByText(/Saving replaces the whole policy/)).toBeTruthy();
  });

  it("renders INTERPRETER_NOT_ACKNOWLEDGED as an actionable message", async () => {
    const put = vi
      .fn()
      .mockRejectedValue(
        new ApiError(400, "INTERPRETER_NOT_ACKNOWLEDGED", "sh is a known interpreter"),
      );
    render(
      <PolicyEditor
        api={{ putInjectionPolicy: put } as unknown as ApiClient}
        handle="k1"
        initial={{}}
        onDone={vi.fn()}
      />,
    );
    fireEvent.submit(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(screen.getByText(/known interpreter/)).toBeTruthy());
    // The refusal has a remedy in this very form — name it.
    expect(screen.getByText(/acknowledgement box/)).toBeTruthy();
  });

  it("does not offer the acknowledgement remedy for an unrelated refusal", async () => {
    const put = vi.fn().mockRejectedValue(new ApiError(403, "ACCESS_DENIED", "nope"));
    render(
      <PolicyEditor
        api={{ putInjectionPolicy: put } as unknown as ApiClient}
        handle="k1"
        initial={{}}
        onDone={vi.fn()}
      />,
    );
    fireEvent.submit(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(screen.getByText("nope")).toBeTruthy());
    expect(screen.queryByText(/acknowledgement box/)).toBeNull();
  });
});
