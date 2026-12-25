"""Emulate a USB device for the QUIC test over bulk endpoints, on one Linux machine.

FunctionFS provides the device end, usbip-vudc and vhci-hcd stand in for the cable. Run as root
in a disposable virtual machine: it loads modules and leaves the gadget behind. It prints the two
variables that tests/kernel/linux/quic/usb.rs needs and keeps the device until it is stopped.
"""

import os
import pathlib
import socket
import struct
import subprocess
import time

GADGET = pathlib.Path("/sys/kernel/config/usb_gadget/charon")
FUNCTIONS = pathlib.Path("/dev/charon-ffs")
HIGH_SPEED = 3
DEVICE_ID = 1 << 16 | 1


def run(*command: str) -> None:
    subprocess.run(command, check=True)


def interface(packet: int) -> bytes:
    """An interface with one bulk endpoint to the host and one from it."""
    return (
        struct.pack("<9B", 9, 4, 0, 0, 2, 0xFF, 0, 0, 1)
        + struct.pack("<4BHB", 7, 5, 0x81, 2, packet, 0)
        + struct.pack("<4BHB", 7, 5, 0x02, 2, packet, 0)
    )


def nodes() -> set[pathlib.Path]:
    return set(pathlib.Path("/dev/bus/usb").glob("*/*"))


def main() -> None:
    for module in ("libcomposite", "usb_f_fs", "usbip-vudc", "vhci-hcd"):
        run("modprobe", module)
    if not os.path.ismount("/sys/kernel/config"):
        run("mount", "-t", "configfs", "none", "/sys/kernel/config")
    GADGET.mkdir()
    (GADGET / "idVendor").write_text("0x1d6b")
    (GADGET / "idProduct").write_text("0x0104")
    (GADGET / "strings/0x409").mkdir()
    (GADGET / "configs/c.1").mkdir()
    (GADGET / "functions/ffs.link").mkdir()
    os.symlink(GADGET / "functions/ffs.link", GADGET / "configs/c.1/ffs.link")
    FUNCTIONS.mkdir()
    run("mount", "-t", "functionfs", "link", str(FUNCTIONS))

    # The gadget lives as long as this file is open.
    control = os.open(FUNCTIONS / "ep0", os.O_RDWR)
    # FUNCTIONFS_DESCRIPTORS_MAGIC_V2 with full-speed and high-speed descriptors, three each.
    body = struct.pack("<2I", 3, 3) + interface(64) + interface(512)
    os.write(control, struct.pack("<3I", 3, 12 + len(body), 1 | 2) + body)
    # FUNCTIONFS_STRINGS_MAGIC with one string in US English.
    text = struct.pack("<H", 0x409) + b"link\0"
    os.write(control, struct.pack("<4I", 2, 16 + len(text), 1, 1) + text)

    before = nodes()
    controller = os.listdir("/sys/class/udc")[0]
    (GADGET / "UDC").write_text(controller)
    listener = socket.create_server(("127.0.0.1", 0))
    host = socket.create_connection(listener.getsockname())
    device, _ = listener.accept()
    udc = pathlib.Path("/sys/class/udc", controller, "device/usbip_sockfd")
    udc.write_text(str(device.fileno()))
    vhci = pathlib.Path("/sys/devices/platform/vhci_hcd.0/attach")
    vhci.write_text(f"0 {host.fileno()} {DEVICE_ID} {HIGH_SPEED}")

    deadline = time.monotonic() + 10
    while not (new := nodes() - before):
        if time.monotonic() > deadline:
            raise SystemExit("the device did not appear")
        time.sleep(0.1)
    time.sleep(1)  # The host still configures the device.
    node = new.pop()
    for path in (node, *FUNCTIONS.glob("ep*")):
        os.chmod(path, 0o666)
    os.chmod(FUNCTIONS, 0o755)
    print(f"CHARON_USB_HOST={node} CHARON_USB_GADGET={FUNCTIONS}", flush=True)
    while True:
        time.sleep(60)


if __name__ == "__main__":
    main()
