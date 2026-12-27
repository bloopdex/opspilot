import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { bytes, ConfirmDialog, StatusBadge } from "./ui";
import { nextPath } from "../pages/Access";

// jsdom has no <dialog> methods.
HTMLDialogElement.prototype.showModal = function () {
  this.open = true;
};
HTMLDialogElement.prototype.close = function () {
  this.open = false;
};

describe("ConfirmDialog", () => {
  it("acts only after the exact name is typed, and starts empty each time", () => {
    const onConfirm = vi.fn();
    const props = { title: "Revoke", confirmText: "web-01", actionLabel: "Revoke agent", onConfirm, onClose: () => {} };
    const { rerender } = render(<ConfirmDialog open {...props}>Gone</ConfirmDialog>);
    const button = screen.getByRole("button", { name: "Revoke agent" });
    expect(button).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Type web-01 to confirm"), { target: { value: "web-0" } });
    expect(button).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Type web-01 to confirm"), { target: { value: "web-01" } });
    fireEvent.click(button);
    expect(onConfirm).toHaveBeenCalledTimes(1);
    rerender(<ConfirmDialog open={false} {...props}>Gone</ConfirmDialog>);
    rerender(<ConfirmDialog open {...props}>Gone</ConfirmDialog>);
    expect(screen.getByLabelText("Type web-01 to confirm")).toHaveValue("");
  });
});

describe("StatusBadge", () => {
  it("never shows a lost job as succeeded", () => {
    render(<StatusBadge status="lost" />);
    expect(screen.getByText("Lost (outcome unknown)")).toBeInTheDocument();
    expect(screen.queryByText(/succeeded/i)).toBeNull();
  });
  it("shows unknown statuses as text", () => {
    render(<StatusBadge status="some_new_state" />);
    expect(screen.getByText("some new state")).toBeInTheDocument();
  });
});

describe("helpers", () => {
  it("formats bytes", () => {
    expect(bytes(512)).toBe("512 B");
    expect(bytes(1536)).toBe("1.5 KiB");
    expect(bytes(null)).toBe("—");
  });
  it("only follows local paths after sign-in", () => {
    expect(nextPath("/servers/1")).toBe("/servers/1");
    expect(nextPath("//evil.example")).toBe("/");
    expect(nextPath("https://evil.example")).toBe("/");
  });
});
