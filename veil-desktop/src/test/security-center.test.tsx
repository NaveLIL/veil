import { fireEvent, render, screen, waitFor } from "@solidjs/testing-library";
import { describe, expect, it, vi, afterEach } from "vitest";
import { FingerprintQR, matchesIdentityQR } from "@/components/identity/FingerprintQR";
import { SecurityCenter, validateReport } from "@/components/chat/SecurityCenter";

const scope = { canonicalServerOrigin: "https://chat.example:443", bindingGeneration: "17" };
vi.mock("@/stores/app", () => ({
  appStore: {
    connected: () => true,
    bindingTransitioning: () => false,
    authenticatedServerScope: () => scope,
    conversations: () => [],
  },
  captureUiSessionEpoch: () => 4,
  isUiSessionEpochCurrent: (n: number) => n === 4,
}));
const current = "ab".repeat(16);
const self = { device: current, name: "PC", status: 1, online: true, seen: "2026-01-01T12:00:00Z" };
const other = { ...self, device: "ef".repeat(16), name: "Second device" };
const privacy = {
  direct: "friends" as const,
  circle: "everyone" as const,
  requests: true,
  presence: false,
  revision: 6,
};
const report = { current, devices: [self, other], events: [], privacy, reads: true, verified: false };
afterEach(() => vi.unstubAllGlobals());

describe("device security", () => {
  it("requires a unique, active current device and a known privacy policy", () => {
    expect(validateReport(report)).toEqual(report);
    for (const devices of [[self, self], [other], [{ ...self, status: 3 }], [{ ...self, status: 99 }]]) {
      expect(() => validateReport({ ...report, devices })).toThrow();
    }
    expect(() => validateReport({ ...report, privacy: { ...privacy, revision: -1 } })).toThrow();
  });
  it("cannot revoke this PC and asks for a PIN before sending a bound revocation", async () => {
    const invoke = vi.fn(async (cmd: string) =>
      cmd === "account_security" ? report : { windows: false },
    );
    vi.stubGlobal("__TAURI_INTERNALS__", { invoke });
    render(() => <SecurityCenter hasPin />);
    fireEvent.click(await screen.findByText("This device"));
    expect(screen.queryByText(/Revoke device/)).toBeNull();
    fireEvent.click(screen.getByText(other.name));
    fireEvent.click(screen.getByText(/Revoke device/));
    const submit = screen.getByText("Revoke permanently");
    expect(submit).toBeDisabled();
    const input = submit.closest("form")!.querySelector("input")!;
    fireEvent.input(input, { target: { value: "123456" } });
    fireEvent.click(submit);
    await waitFor(() =>
      expect(invoke).toHaveBeenCalledWith(
        "revoke_device",
        {
          device: other.device,
          pin: "123456",
          expectedServerOrigin: scope.canonicalServerOrigin,
          expectedBindingGeneration: "17",
        },
        undefined,
      ),
    );
    expect(input.value).toBe("");
  });
  it("submits complete settings with the reviewed revision", async () => {
    const invoke = vi.fn(async (cmd: string) =>
      cmd === "account_security" ? report : { windows: false },
    );
    vi.stubGlobal("__TAURI_INTERNALS__", { invoke });
    render(() => <SecurityCenter privacy hasPin />);
    fireEvent.click(await screen.findByText("Friend requests"));
    await waitFor(() =>
      expect(invoke).toHaveBeenCalledWith(
        "set_contact_policy",
        {
          policy: { ...privacy, requests: false },
          expectedServerOrigin: scope.canonicalServerOrigin,
          expectedBindingGeneration: "17",
        },
        undefined,
      ),
    );
  });
  it("binds QR data to the exact fingerprint, including version and length", () => {
    const fp = "cd".repeat(32),
      data = "veil-identity:account-v2:" + fp;
    expect(matchesIdentityQR(data, fp)).toBe(true);
    for (const bad of [data + "0", data + "\n", data.replace("v2", "v1"), data.toUpperCase()])
      expect(matchesIdentityQR(bad, fp)).toBe(false);
    expect(matchesIdentityQR(data, "a".repeat(64))).toBe(false);
    render(() => <FingerprintQR fingerprint={fp} />);
    fireEvent.click(screen.getByText("Compare by QR"));
    expect(screen.getByRole("img", { name: "Account fingerprint QR" })).toBeInTheDocument();
    expect(document.querySelector(".veil-qr svg image")).toBeNull();
  });
});
