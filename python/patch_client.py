"""Unified patcher for the HQ client binary.

This tool combines the existing chat target patch and lobby count patch.
For chat, it always disables the hardcoded chat IP overwrite so DNS resolution
is respected again. The embedded host string can then be:

1. kept as the original `chat.hqteam.net`
2. replaced with a user-provided IPv4
3. replaced with a user-provided hostname
"""

from __future__ import annotations

import argparse
import ipaddress
import shutil
import struct
import sys
from pathlib import Path

# Chat overwrite patch
CHAT_PATCH_OFFSET = 0x00053BB0
CHAT_PATCH_ORIGINAL = bytes.fromhex(
    "bf840c4f00"
    "83c9ff"
    "33c0"
    "8d54240c"
    "f2ae"
    "f7d1"
    "2bf9"
    "8bc1"
    "8bf7"
    "8bfa"
    "c1e902"
    "f3a5"
    "8bc8"
    "83e103"
    "f3a4"
)
CHAT_PATCH_NOP = b"\x90" * len(CHAT_PATCH_ORIGINAL)

# Embedded chat host string slot.
CHAT_HOST_OFFSET = 0x000F0C94
CHAT_HOST_ORIGINAL = b"chat.hqteam.net\x00"
CHAT_HOST_SIZE = len(CHAT_HOST_ORIGINAL)

# Lobby count patch
LOBBY_SITE_OFFSET = 0x0005EE6A
LOBBY_SITE_SIZE = 6
LOBBY_SITE_ORIGINAL = bytes.fromhex("8B1528B5C400")
LOBBY_SITE_RETURN = 0x0005EE70  # next instruction after site
LOBBY_CALL_TARGET = 0x0005B390  # FUN_0045b390 file offset
LOBBY_CAVE_DEFAULT = 0x000E4AE5
LOBBY_CAVE_SIZE = 21


def _build_lobby_cave_code(cave_off: int) -> bytes:
    """Build lobby cave code with relative offsets adjusted for cave location."""
    code = bytearray(LOBBY_CAVE_SIZE)
    code[0] = 0x51                                          # push ecx
    code[1] = 0x50                                          # push eax
    code[2:7] = b"\xB9\x48\x2B\xC5\x00"                   # mov ecx, 0x00C52B48
    code[7] = 0xE8                                          # call FUN_0045b390
    struct.pack_into("<i", code, 8, LOBBY_CALL_TARGET - (cave_off + 12))
    code[12:14] = b"\x8B\xD0"                              # mov edx, eax
    code[14] = 0x58                                         # pop eax
    code[15] = 0x59                                         # pop ecx
    code[16] = 0xE9                                         # jmp back
    struct.pack_into("<i", code, 17, LOBBY_SITE_RETURN - (cave_off + 21))
    return bytes(code)


def _build_site_jmp(cave_off: int) -> bytes:
    """Build the 6-byte site redirect (jmp rel32 + nop)."""
    buf = bytearray(LOBBY_SITE_SIZE)
    buf[0] = 0xE9
    struct.pack_into("<i", buf, 1, cave_off - (LOBBY_SITE_OFFSET + 5))
    buf[5] = 0x90
    return bytes(buf)


def _get_exec_ranges(data: bytearray) -> list[tuple[int, int]]:
    """Parse PE sections, return list of (start, end) for executable sections."""
    import struct as _st
    e_lfanew = _st.unpack_from("<I", data, 0x3C)[0]
    coff = e_lfanew + 4
    num_sections = _st.unpack_from("<H", data, coff + 2)[0]
    opt_size = _st.unpack_from("<H", data, coff + 16)[0]
    sec_start = coff + 20 + opt_size
    ranges = []
    for i in range(num_sections):
        s = sec_start + i * 40
        raw_size = _st.unpack_from("<I", data, s + 16)[0]
        raw_ptr = _st.unpack_from("<I", data, s + 20)[0]
        chars = _st.unpack_from("<I", data, s + 36)[0]
        if chars & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
            ranges.append((raw_ptr, raw_ptr + raw_size))
    return ranges


def _find_code_cave(data: bytearray, size: int) -> int:
    """Find the last run of >= size consecutive zero bytes in executable sections."""
    best = -1
    for start, end in _get_exec_ranges(data):
        run = 0
        for i in range(start, end):
            if data[i] == 0:
                run += 1
                if run >= size:
                    best = i - size + 1
            else:
                run = 0
    return best


def _ensure_backup(exe_path: Path) -> None:
    backup = exe_path.with_suffix(".exe.bak")
    if not backup.exists():
        shutil.copy2(exe_path, backup)
        print(f"Backup: {backup}")


def _validate_ipv4(server_ip: str) -> str:
    return str(ipaddress.IPv4Address(server_ip.strip()))


def _build_chat_host_bytes(host_value: str) -> bytes:
    encoded = host_value.strip().encode("ascii")
    if len(encoded) >= CHAT_HOST_SIZE:
        raise ValueError(
            f"Chat host is too long for the embedded host slot ({CHAT_HOST_SIZE - 1} chars max)"
        )
    return encoded + b"\x00" + (b"\x00" * (CHAT_HOST_SIZE - len(encoded) - 1))


def _patch_chat_target(data: bytearray, host_value: str | None) -> list[str]:
    messages: list[str] = []

    patch_current = data[CHAT_PATCH_OFFSET : CHAT_PATCH_OFFSET + len(CHAT_PATCH_ORIGINAL)]
    if patch_current == CHAT_PATCH_ORIGINAL:
        data[CHAT_PATCH_OFFSET : CHAT_PATCH_OFFSET + len(CHAT_PATCH_ORIGINAL)] = CHAT_PATCH_NOP
        messages.append(
            f"Patched chat overwrite block at 0x{CHAT_PATCH_OFFSET:X} ({len(CHAT_PATCH_ORIGINAL)} bytes)"
        )
    elif patch_current == CHAT_PATCH_NOP:
        messages.append("Chat overwrite block already patched")
    else:
        raise ValueError(
            f"Unexpected bytes at chat patch offset 0x{CHAT_PATCH_OFFSET:X}: {patch_current.hex()}"
        )

    target_bytes = CHAT_HOST_ORIGINAL if host_value is None else _build_chat_host_bytes(host_value)
    host_current = data[CHAT_HOST_OFFSET : CHAT_HOST_OFFSET + CHAT_HOST_SIZE]
    if host_current not in (CHAT_HOST_ORIGINAL, target_bytes):
        raise ValueError(
            f"Unexpected bytes at chat host offset 0x{CHAT_HOST_OFFSET:X}: {host_current.hex()}"
        )

    if host_current != target_bytes:
        data[CHAT_HOST_OFFSET : CHAT_HOST_OFFSET + CHAT_HOST_SIZE] = target_bytes
        if host_value is None:
            messages.append(f"Restored chat host string at 0x{CHAT_HOST_OFFSET:X} -> chat.hqteam.net")
        else:
            messages.append(
                f"Patched chat host string at 0x{CHAT_HOST_OFFSET:X} -> {host_value}"
            )
    else:
        if host_value is None:
            messages.append("Chat host string already set to chat.hqteam.net")
        else:
            messages.append(f"Chat host string already set to {host_value}")

    return messages


def _unpatch_chat_target(data: bytearray) -> list[str]:
    messages: list[str] = []

    patch_current = data[CHAT_PATCH_OFFSET : CHAT_PATCH_OFFSET + len(CHAT_PATCH_ORIGINAL)]
    if patch_current == CHAT_PATCH_NOP:
        data[CHAT_PATCH_OFFSET : CHAT_PATCH_OFFSET + len(CHAT_PATCH_ORIGINAL)] = CHAT_PATCH_ORIGINAL
        messages.append(f"Restored chat overwrite block at 0x{CHAT_PATCH_OFFSET:X}")
    elif patch_current == CHAT_PATCH_ORIGINAL:
        messages.append("Chat overwrite block already original")
    else:
        raise ValueError(
            f"Unexpected bytes at chat patch offset 0x{CHAT_PATCH_OFFSET:X}: {patch_current.hex()}"
        )

    host_current = data[CHAT_HOST_OFFSET : CHAT_HOST_OFFSET + CHAT_HOST_SIZE]
    if host_current == CHAT_HOST_ORIGINAL:
        messages.append("Chat host string already original")
    elif host_current.endswith(b"\x00"):
        data[CHAT_HOST_OFFSET : CHAT_HOST_OFFSET + CHAT_HOST_SIZE] = CHAT_HOST_ORIGINAL
        messages.append(f"Restored chat host string at 0x{CHAT_HOST_OFFSET:X}")
    else:
        raise ValueError(
            f"Unexpected bytes at chat host offset 0x{CHAT_HOST_OFFSET:X}: {host_current.hex()}"
        )

    return messages


def _patch_lobby_count(data: bytearray) -> list[str]:
    messages: list[str] = []
    site_cur = data[LOBBY_SITE_OFFSET : LOBBY_SITE_OFFSET + LOBBY_SITE_SIZE]

    # Check if already patched: site is E9 xx xx xx xx 90
    if site_cur[0] == 0xE9 and site_cur[5] == 0x90:
        rel = struct.unpack_from("<i", site_cur, 1)[0]
        existing_cave = LOBBY_SITE_OFFSET + 5 + rel
        expected = _build_lobby_cave_code(existing_cave)
        if data[existing_cave : existing_cave + LOBBY_CAVE_SIZE] == expected:
            return [f"Lobby count patch already applied (cave 0x{existing_cave:X})"]

    # Site must be original
    if site_cur != LOBBY_SITE_ORIGINAL:
        raise ValueError(
            f"Unexpected bytes at lobby patch offset 0x{LOBBY_SITE_OFFSET:X}: {site_cur.hex()}"
        )

    # Find a code cave: try default first, then scan
    default_region = data[LOBBY_CAVE_DEFAULT : LOBBY_CAVE_DEFAULT + LOBBY_CAVE_SIZE]
    if default_region == b"\x00" * LOBBY_CAVE_SIZE:
        cave_off = LOBBY_CAVE_DEFAULT
    else:
        messages.append(f"Default cave 0x{LOBBY_CAVE_DEFAULT:X} occupied, scanning for free region...")
        cave_off = _find_code_cave(data, LOBBY_CAVE_SIZE)

    if cave_off < 0:
        raise ValueError("No suitable code cave found")

    cave_code = _build_lobby_cave_code(cave_off)
    site_jmp = _build_site_jmp(cave_off)

    data[cave_off : cave_off + LOBBY_CAVE_SIZE] = cave_code
    data[LOBBY_SITE_OFFSET : LOBBY_SITE_OFFSET + LOBBY_SITE_SIZE] = site_jmp
    messages.append(f"Patched lobby code cave at 0x{cave_off:X}")
    messages.append(f"Patched lobby redirect at 0x{LOBBY_SITE_OFFSET:X} -> 0x{cave_off:X}")
    return messages


def _unpatch_lobby_count(data: bytearray) -> list[str]:
    messages: list[str] = []
    site_cur = data[LOBBY_SITE_OFFSET : LOBBY_SITE_OFFSET + LOBBY_SITE_SIZE]

    # Already original?
    if site_cur == LOBBY_SITE_ORIGINAL:
        return ["Lobby count patch already original"]

    # Site must be our jmp+nop pattern
    if site_cur[0] != 0xE9 or site_cur[5] != 0x90:
        raise ValueError(
            f"Unexpected bytes at lobby patch offset 0x{LOBBY_SITE_OFFSET:X}: {site_cur.hex()}"
        )

    # Follow the jmp to find the cave
    rel = struct.unpack_from("<i", site_cur, 1)[0]
    cave_off = LOBBY_SITE_OFFSET + 5 + rel

    # Verify it's our code
    expected = _build_lobby_cave_code(cave_off)
    cave_cur = data[cave_off : cave_off + LOBBY_CAVE_SIZE]
    if cave_cur != expected:
        raise ValueError(
            f"Unexpected bytes at cave offset 0x{cave_off:X}: {cave_cur.hex()}"
        )

    data[LOBBY_SITE_OFFSET : LOBBY_SITE_OFFSET + LOBBY_SITE_SIZE] = LOBBY_SITE_ORIGINAL
    data[cave_off : cave_off + LOBBY_CAVE_SIZE] = b"\x00" * LOBBY_CAVE_SIZE
    messages.append(f"Restored lobby redirect at 0x{LOBBY_SITE_OFFSET:X}")
    messages.append(f"Restored lobby code cave at 0x{cave_off:X}")
    return messages


def _load_data(exe_path: Path) -> bytearray:
    if not exe_path.exists():
        raise FileNotFoundError(f"File not found: {exe_path}")
    return bytearray(exe_path.read_bytes())


def _clear_pe_checksum(data: bytearray) -> None:
    """Zero out the PE checksum to avoid SmartScreen mismatch warnings."""
    e_lfanew = struct.unpack_from('<I', data, 0x3C)[0]
    checksum_off = e_lfanew + 4 + 20 + 64
    if checksum_off + 4 <= len(data):
        struct.pack_into('<I', data, checksum_off, 0)


def _save_data(exe_path: Path, data: bytearray) -> None:
    _clear_pe_checksum(data)
    exe_path.write_bytes(data)


def patch_all(exe_path: Path, host_value: str | None) -> None:
    data = _load_data(exe_path)
    _ensure_backup(exe_path)

    messages = []
    messages.extend(_patch_chat_target(data, host_value))
    messages.extend(_patch_lobby_count(data))

    _save_data(exe_path, data)
    print(f"Target: {exe_path}")
    for message in messages:
        print(message)


def unpatch_all(exe_path: Path) -> None:
    data = _load_data(exe_path)
    messages = []
    messages.extend(_unpatch_chat_target(data))
    messages.extend(_unpatch_lobby_count(data))
    _save_data(exe_path, data)

    print(f"Target: {exe_path}")
    for message in messages:
        print(message)


def patch_chat_only(exe_path: Path, host_value: str | None) -> None:
    data = _load_data(exe_path)
    _ensure_backup(exe_path)
    messages = _patch_chat_target(data, host_value)
    _save_data(exe_path, data)

    print(f"Target: {exe_path}")
    for message in messages:
        print(message)


def unpatch_chat_only(exe_path: Path) -> None:
    data = _load_data(exe_path)
    messages = _unpatch_chat_target(data)
    _save_data(exe_path, data)

    print(f"Target: {exe_path}")
    for message in messages:
        print(message)


def patch_lobby_only(exe_path: Path) -> None:
    data = _load_data(exe_path)
    _ensure_backup(exe_path)
    messages = _patch_lobby_count(data)
    _save_data(exe_path, data)

    print(f"Target: {exe_path}")
    for message in messages:
        print(message)


def unpatch_lobby_only(exe_path: Path) -> None:
    data = _load_data(exe_path)
    messages = _unpatch_lobby_count(data)
    _save_data(exe_path, data)

    print(f"Target: {exe_path}")
    for message in messages:
        print(message)


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Patch the HQ client binary.")
    parser.add_argument(
        "exe_path",
        nargs="?",
        default=None,
        help="Path to the client executable to patch.",
    )
    parser.add_argument(
        "--mode",
        choices=("all", "chat", "lobby"),
        default="all",
        help="Select which patch set to apply.",
    )
    parser.add_argument(
        "--server-ip",
        help="IPv4 address to embed for the chat server target.",
    )
    parser.add_argument(
        "--server-host",
        help="Hostname to embed for the chat server target.",
    )
    parser.add_argument(
        "--preserve-chat-domain",
        action="store_true",
        help="Keep the embedded chat.hqteam.net host string and only disable the hardcoded IP overwrite.",
    )
    parser.add_argument(
        "--unpatch",
        action="store_true",
        help="Restore original bytes instead of patching.",
    )
    return parser.parse_args(argv)


def _resolve_chat_target(args: argparse.Namespace) -> str | None:
    chosen = int(bool(args.server_ip)) + int(bool(args.server_host)) + int(bool(args.preserve_chat_domain))
    if chosen > 1:
        raise ValueError("Use only one of --server-ip, --server-host, or --preserve-chat-domain")
    if args.preserve_chat_domain:
        return None
    if args.server_ip:
        return _validate_ipv4(args.server_ip)
    if args.server_host:
        return args.server_host.strip()
    host_value = input("Chat target (IPv4 or hostname, blank keeps chat.hqteam.net): ").strip()
    if not host_value:
        return None
    try:
        return _validate_ipv4(host_value)
    except ValueError:
        return host_value


def run(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    if args.exe_path is None:
        print("ERROR: No target file given.")
        print("Usage: patch_client.py [options] <client.exe>")
        print("Run with --help for the full option list.")
        return 1
    exe_path = Path(args.exe_path)

    try:
        if args.unpatch:
            if args.mode == "all":
                unpatch_all(exe_path)
            elif args.mode == "chat":
                unpatch_chat_only(exe_path)
            else:
                unpatch_lobby_only(exe_path)
            return 0

        if args.mode == "all":
            patch_all(exe_path, _resolve_chat_target(args))
        elif args.mode == "chat":
            patch_chat_only(exe_path, _resolve_chat_target(args))
        else:
            patch_lobby_only(exe_path)
        return 0
    except (FileNotFoundError, OSError, ValueError) as exc:
        print(f"ERROR: {exc}")
        return 1


def main() -> None:
    sys.exit(run())


if __name__ == "__main__":
    main()
