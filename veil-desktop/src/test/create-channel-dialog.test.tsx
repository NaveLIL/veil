import { render, screen, waitFor } from "@solidjs/testing-library";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { CreateChannelDialog } from "@/components/server/CreateChannelDialog";
import type { Channel } from "@/stores/app";

const createChannel = vi.hoisted(() => vi.fn<(...args: unknown[]) => Promise<Channel | null>>());

vi.mock("@/stores/app", () => ({
  appStore: { createChannel },
  captureUiSessionEpoch: () => 1,
  isUiSessionEpochCurrent: () => true,
}));

const room: Channel = {
  id: "room-1",
  serverId: "space-1",
  name: "release-notes",
  channelType: 0,
  categoryId: "category-1",
  nsfw: false,
  position: 2,
  slowmodeSecs: 0,
};

describe("Room creation", () => {
  beforeEach(() => createChannel.mockReset());

  it("submits a text room to the category shown in the dialog", async () => {
    const user = userEvent.setup();
    const onRoomCreated = vi.fn();
    const onClose = vi.fn();
    createChannel.mockResolvedValueOnce(room);

    render(() => (
      <CreateChannelDialog
        serverId="space-1"
        category={{ id: "category-1", name: "Planning" }}
        onRoomCreated={onRoomCreated}
        onClose={onClose}
      />
    ));

    expect(screen.getByText("Planning")).toBeInTheDocument();
    expect(screen.queryByRole("group", { name: "Room type" })).not.toBeInTheDocument();
    await user.type(screen.getByRole("textbox", { name: "Room name" }), "Release Notes{Enter}");

    expect(createChannel).toHaveBeenCalledExactlyOnceWith("space-1", "release-notes", 0, "category-1");
    expect(onRoomCreated).toHaveBeenCalledExactlyOnceWith(room);
    expect(onClose).toHaveBeenCalledOnce();
  });

  it("keeps root category creation available without opening a conversation", async () => {
    const user = userEvent.setup();
    const onRoomCreated = vi.fn();
    const onClose = vi.fn();
    createChannel.mockResolvedValueOnce({ ...room, channelType: 2, categoryId: undefined });

    render(() => <CreateChannelDialog serverId="space-1" onRoomCreated={onRoomCreated} onClose={onClose} />);

    await user.click(screen.getByRole("button", { name: /^Category/ }));
    await user.type(screen.getByRole("textbox", { name: "Category name" }), "Release Notes");
    await user.click(screen.getByRole("button", { name: "Create Category" }));

    expect(createChannel).toHaveBeenCalledExactlyOnceWith("space-1", "Release Notes", 2, undefined);
    expect(onRoomCreated).not.toHaveBeenCalled();
    expect(onClose).toHaveBeenCalledOnce();
  });

  it("does not navigate or close another dialog when a discarded request finishes", async () => {
    const user = userEvent.setup();
    const onRoomCreated = vi.fn();
    const onClose = vi.fn();
    let finish!: (created: Channel) => void;
    const response = new Promise<Channel>((resolve) => { finish = resolve; });
    createChannel.mockReturnValueOnce(response);

    const { unmount } = render(() => (
      <CreateChannelDialog serverId="space-1" onRoomCreated={onRoomCreated} onClose={onClose} />
    ));
    await user.type(screen.getByRole("textbox", { name: "Room name" }), "Release Notes{Enter}");
    await waitFor(() => expect(createChannel).toHaveBeenCalledOnce());
    unmount();

    finish(room);
    await response;
    expect(onRoomCreated).not.toHaveBeenCalled();
    expect(onClose).not.toHaveBeenCalled();
  });
});
