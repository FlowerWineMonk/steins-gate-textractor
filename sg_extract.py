#!/usr/bin/env python3
"""
Steins;Gate Text Extractor - Linux Native
Reads game memory directly via /proc/<pid>/mem.
Uses ptrace for hook installation (no Wine needed).
"""

import struct
import os
import sys
import time
import ctypes
import signal
import subprocess

# === ptrace constants ===
PTRACE_ATTACH = 16
PTRACE_DETACH = 17
PTRACE_POKEDATA = 5
PTRACE_PEEKDATA = 2

libc = ctypes.CDLL("libc.so.6", use_errno=True)

# === Process / Memory ===

def find_game_pid():
    for pid_dir in os.listdir("/proc"):
        if not pid_dir.isdigit():
            continue
        try:
            with open(f"/proc/{pid_dir}/cmdline", "rb") as f:
                cmdline = f.read().decode(errors="ignore")
            if "Game.exe" in cmdline and "mages_sgate" in cmdline:
                return int(pid_dir)
        except:
            pass
    return None

def read_mem(pid, addr, size):
    with open(f"/proc/{pid}/mem", "rb") as f:
        f.seek(addr)
        return f.read(size)

def read_dword(pid, addr):
    return struct.unpack("<I", read_mem(pid, addr, 4))[0]

def read_byte(pid, addr):
    return read_mem(pid, addr, 1)[0]

def ptrace_write_bytes(pid, addr, data):
    """Write bytes to process via ptrace (works on any mapped region).
    On x86_64, POKEDATA writes 8 bytes, so we must read-modify-write."""
    data = bytearray(data)
    # Pad to 8-byte boundary with original bytes
    if len(data) % 8 != 0:
        extra = 8 - (len(data) % 8)
        orig = bytearray(read_mem(pid, addr + len(data), extra))
        data = data + orig

    ret = libc.ptrace(PTRACE_ATTACH, pid, 0, 0)
    if ret == -1:
        errno = ctypes.get_errno()
        raise Exception(f"ptrace attach failed: {os.strerror(errno)}")
    os.waitpid(pid, 0)
    try:
        for i in range(0, len(data), 8):
            word = struct.unpack("<Q", data[i:i+8])[0]
            r = libc.ptrace(PTRACE_POKEDATA, pid, ctypes.c_void_p(addr + i), ctypes.c_void_p(word))
            if r == -1:
                raise Exception(f"ptrace pokedata failed at {hex(addr+i)}")
    finally:
        libc.ptrace(PTRACE_DETACH, pid, 0, 0)

# === PE Parsing ===

def get_text_section(pid, base):
    """Parse PE headers to find .text section base and size."""
    dos = read_mem(pid, base, 64)
    e_lfanew = struct.unpack_from("<I", dos, 0x3C)[0]

    pe_sig_size = 4
    file_header_size = 20
    nt_hdr = read_mem(pid, base + e_lfanew, pe_sig_size + file_header_size + 256)

    num_sections = struct.unpack_from("<H", nt_hdr, pe_sig_size + 2)[0]
    size_optional = struct.unpack_from("<H", nt_hdr, pe_sig_size + 16)[0]

    sec_start = e_lfanew + pe_sig_size + file_header_size + size_optional
    for i in range(num_sections):
        sec = read_mem(pid, base + sec_start + i * 40, 40)
        name = sec[:8].rstrip(b'\x00')
        if name == b'.text':
            vsize = struct.unpack_from("<I", sec, 8)[0]
            vaddr = struct.unpack_from("<I", sec, 12)[0]
            return base + vaddr, vsize
    return 0, 0

# === Signature Scanning ===

def parse_pattern(pattern_str):
    parts = pattern_str.split()
    pattern = []
    mask = []
    for p in parts:
        if p == '??':
            pattern.append(0)
            mask.append(False)
        else:
            pattern.append(int(p, 16))
            mask.append(True)
    return bytes(pattern), mask

def sigscan(data, pattern_str):
    pattern, mask = parse_pattern(pattern_str)
    plen = len(pattern)
    for i in range(len(data) - plen + 1):
        match = True
        for j in range(plen):
            if mask[j] and data[i + j] != pattern[j]:
                match = False
                break
        if match:
            return i
    return -1

def batch_sigscan(pid, section_base, section_size, patterns):
    data = read_mem(pid, section_base, section_size)
    results = []
    for pat in patterns:
        offset = sigscan(data, pat)
        results.append(section_base + offset if offset >= 0 else 0)
    return results

# === Charset ===

def load_charset(path):
    with open(path, "rb") as f:
        data = f.read()
    mapping = []
    for i in range(0, len(data), 2):
        cp = struct.unpack("<H", data[i:i+2])[0]
        mapping.append(chr(cp))
    return mapping

def lookup_cp(mapping, codepoint):
    if codepoint < len(mapping):
        return mapping[codepoint]
    return '\0'

# === MAGES String Decoding ===

def skip_achievement_tag(pid, cur_index):
    token = read_byte(pid, cur_index)
    while token:
        if token & 0x80:
            size = ((token & 0x60) >> 5) + 2
            cur_index += size
        else:
            cur_index += 2
        token = read_byte(pid, cur_index)
    return cur_index

def extract_mages_string(pid, string_start, mapping, with_speaker=False):
    SPEAKER_TAG = 1
    TEXT_TAG = 2
    MARKUP_END_TAG = 3
    ACHIEVE_WORD_TAG = 4

    speaker = ""
    text = ""
    cur_builder = ""
    target = "text"

    cur_index = string_start
    token = read_byte(pid, cur_index)

    while token != 0xFF:
        if not (token & 0x80):
            # Save current builder to target
            if target == "text":
                text = cur_builder
            elif target == "speaker":
                speaker = cur_builder

            tag = token & 0x7F
            if tag == SPEAKER_TAG:
                target = "speaker"
                cur_builder = speaker
            elif tag in (TEXT_TAG,):
                target = "text"
                cur_builder = text
            elif tag == ACHIEVE_WORD_TAG:
                cur_index = skip_achievement_tag(pid, cur_index + 1)
                cur_index += 1
                token = read_byte(pid, cur_index)
                continue
            elif tag == MARKUP_END_TAG:
                pass
            else:
                pass
        else:
            cur_index += 1
            hi = token & 0x7F
            lo = read_byte(pid, cur_index)
            codepoint = (hi << 8) | lo
            cur_builder += lookup_cp(mapping, codepoint)

        cur_index += 1
        token = read_byte(pid, cur_index)

    if target == "text":
        text = cur_builder
    elif target == "speaker":
        speaker = cur_builder

    return speaker, text

# === Hook Installation ===

def find_rwx_region(pid):
    """Find a suitable RWX region for hook code."""
    with open(f"/proc/{pid}/maps", "r") as f:
        for line in f:
            parts = line.split()
            if 'rwxp' in parts[1]:
                start, end = parts[0].split('-')
                return int(start, 16), int(end, 16)
    return 0, 0

def install_hook(pid, hook_address, rwx_base, text_ptr_addr):
    """Install the main text hook.

    Hook code (17 bytes):
      A3 xx xx xx xx           mov [text_ptr_addr], eax   ; save string pointer
      83 87 4C 01 00 00 02     add [edi+0x14C], 2         ; original instruction
      E9 xx xx xx xx           jmp back                   ; return to caller

    At hook_address, overwrite 7 bytes with:
      E9 xx xx xx xx           jmp hook_code
      90 90                    nop nop
    """
    # Build hook code
    hook_code = bytearray(17)
    # mov [text_ptr_addr], eax
    hook_code[0] = 0xA3
    struct.pack_into("<I", hook_code, 1, text_ptr_addr)
    # add [edi+0x14C], 2
    hook_code[5] = 0x83
    hook_code[6] = 0x87
    struct.pack_into("<I", hook_code, 7, 0x14C)
    hook_code[11] = 0x02
    # jmp back (relative offset to hook_address + 7)
    hook_code[12] = 0xE9
    jmp_back_target = hook_address + 7
    jmp_back_source = rwx_base + 17
    rel_jmp = jmp_back_target - jmp_back_source
    struct.pack_into("<i", hook_code, 13, rel_jmp)

    # Build jump at hook point
    patch = bytearray(7)
    patch[0] = 0xE9  # jmp
    rel_jmp_to_hook = rwx_base - hook_address - 5
    struct.pack_into("<i", patch, 1, rel_jmp_to_hook)
    patch[5] = 0x90  # nop
    patch[6] = 0x90  # nop

    # Pad hook_code and patch to 8-byte boundaries
    hook_padded = bytearray(hook_code)
    if len(hook_padded) % 8 != 0:
        extra = 8 - (len(hook_padded) % 8)
        orig = bytearray(read_mem(pid, rwx_base + len(hook_padded), extra))
        hook_padded = hook_padded + orig

    patch_padded = bytearray(patch)
    if len(patch_padded) % 8 != 0:
        extra = 8 - (len(patch_padded) % 8)
        orig = bytearray(read_mem(pid, hook_address + len(patch_padded), extra))
        patch_padded = patch_padded + orig

    # Write hook code to RWX region and patch at hook point
    ret = libc.ptrace(PTRACE_ATTACH, pid, 0, 0)
    if ret == -1:
        errno = ctypes.get_errno()
        raise Exception(f"ptrace attach failed: {os.strerror(errno)}")
    os.waitpid(pid, 0)
    try:
        # Write hook code (8 bytes at a time)
        for i in range(0, len(hook_padded), 8):
            word = struct.unpack("<Q", hook_padded[i:i+8])[0]
            libc.ptrace(PTRACE_POKEDATA, pid, ctypes.c_void_p(rwx_base + i), ctypes.c_void_p(word))

        # Write text_ptr initial value (0) - 8 bytes, preserve upper 4
        orig_q = libc.ptrace(PTRACE_PEEKDATA, pid, ctypes.c_void_p(text_ptr_addr), 0)
        libc.ptrace(PTRACE_POKEDATA, pid, ctypes.c_void_p(text_ptr_addr), ctypes.c_void_p(orig_q & 0xFFFFFFFF00000000))

        # Patch hook point (8 bytes at a time)
        for i in range(0, len(patch_padded), 8):
            word = struct.unpack("<Q", patch_padded[i:i+8])[0]
            libc.ptrace(PTRACE_POKEDATA, pid, ctypes.c_void_p(hook_address + i), ctypes.c_void_p(word))

        # Verify hook code
        time.sleep(0.01)
        verify = read_mem(pid, rwx_base, len(hook_code))
        if verify != bytes(hook_code):
            print(f"Hook verification FAILED!")
            print(f"Expected: {bytes(hook_code).hex()}")
            print(f"Got:      {verify.hex()}")
            raise Exception("Hook code verification failed")
        verify_patch = read_mem(pid, hook_address, len(patch))
        if verify_patch != bytes(patch):
            print(f"Patch verification FAILED!")
            print(f"Expected: {bytes(patch).hex()}")
            print(f"Got:      {verify_patch.hex()}")
            raise Exception("Patch verification failed")
    finally:
        libc.ptrace(PTRACE_DETACH, pid, 0, 0)

# === Email Extraction ===

def find_email_text(pid, unk1, unk2, unk3):
    v2 = read_dword(pid, unk3 + (unk1 * 4))
    b5 = read_byte(pid, v2 + 5)
    b6 = read_byte(pid, v2 + 6)
    b7 = read_byte(pid, v2 + 7)
    v3 = unk2 + ((b5 + ((b6 + (b7 << 8)) << 8)) << 6)
    v4 = v2 + read_byte(pid, v2 + 4)
    idx = 4 * v3
    b0 = read_byte(pid, v4 + idx)
    b1 = read_byte(pid, v4 + idx + 1)
    b2 = read_byte(pid, v4 + idx + 2)
    b3 = read_byte(pid, v4 + idx + 3)
    return v2 + (256 * (b1 + ((b2 + (b3 << 8)) << 8)) + b0)

# === Clipboard ===

def copy_to_clipboard(text):
    try:
        proc = subprocess.Popen(['xclip', '-selection', 'clipboard'], stdin=subprocess.PIPE)
        proc.communicate(text.encode('utf-8'))
    except:
        try:
            proc = subprocess.Popen(['xsel', '--clipboard', '--input'], stdin=subprocess.PIPE)
            proc.communicate(text.encode('utf-8'))
        except:
            pass

# === Main ===

def main():
    print("Steins;Gate Text Extractor (Linux Native)")
    print("Looking for Game.exe...")

    pid = find_game_pid()
    if not pid:
        print("Game.exe not found! Make sure the game is running.")
        sys.exit(1)

    print(f"Found Game.exe (PID={pid})")

    base = 0x00400000  # Known base from maps
    text_base, text_size = get_text_section(pid, base)
    print(f".text section at {hex(text_base)}, size {hex(text_size)}")

    # Load charset
    charset_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mages_charset.bin")
    if not os.path.exists(charset_path):
        print(f"mages_charset.bin not found at {charset_path}")
        sys.exit(1)
    mapping = load_charset(charset_path)
    print(f"Loaded charset ({len(mapping)} entries)")

    # Detect game version (SG vs SG0)
    print("Loading signatures...")
    detect_result = batch_sigscan(pid, text_base, text_size, [
        "FF 34 DD ?? ?? ?? ?? FF",  # SG0 only
        "80 ?? ?? ?? ?? 40 50 FF",  # SG only
    ])

    if detect_result[0]:
        print("Detected STEINS;GATE 0")
        game = "SG0"
    elif detect_result[1]:
        print("Detected STEINS;GATE")
        game = "SG"
    else:
        print("Failed to detect game version")
        sys.exit(1)

    # Load SG signatures
    if game == "SG":
        result = batch_sigscan(pid, text_base, text_size, [
            "FC A1 ?? ?? ?? ?? 53",            # phone_data_ptr
            "C1 02 51",                         # unk1_counter_ptr
            "80 ?? ?? ?? ?? 40 50 FF",          # unk2_email_data_ptr
            "34 85 ?? ?? ?? ?? 0F",             # unk3_find_email_ptr
            "FF FF 00 00 E8 ?? ?? ?? ?? 8B 87 4C",  # main_text_ptr
            "8B 80 5C 6A 00 00 8D 0C C5 00 00 00 00 2B C8",  # string_lookup_scalar
        ])
        if 0 in result[:5]:
            print(f"Failed to find all signatures: {[hex(r) for r in result]}")
            sys.exit(1)

        phone_data_ptr = read_dword(pid, result[0] + 2)
        unk1_counter_ptr = read_dword(pid, result[1] + 5)
        unk2_email_data_ptr = read_dword(pid, result[2] + 1)
        unk3_find_email_ptr = read_dword(pid, result[3] + 2)
        main_text_hook_ptr = result[4] + 36
        string_lookup_scalar = 0x38 if result[5] else 0x34

        print(f"Signatures loaded:")
        print(f"  phone_data_ptr:    {hex(phone_data_ptr)}")
        print(f"  unk1_counter_ptr:  {hex(unk1_counter_ptr)}")
        print(f"  unk2_email_data:   {hex(unk2_email_data_ptr)}")
        print(f"  unk3_find_email:   {hex(unk3_find_email_ptr)}")
        print(f"  hook_point:        {hex(main_text_hook_ptr)}")
    else:
        print("SG0 is not fully supported yet")
        sys.exit(1)

    # Find RWX region for hook code - use the END to avoid Wine's JIT area
    rwx_start, rwx_end = find_rwx_region(pid)
    if not rwx_start:
        print("No RWX region found for hook code")
        sys.exit(1)
    print(f"RWX region at {hex(rwx_start)}-{hex(rwx_end)}")

    # Use end of RWX region (less likely to conflict with Wine JIT)
    hook_code_addr = rwx_end - 0x200
    text_ptr_addr = rwx_end - 0x100  # text pointer storage

    # Verify original bytes at hook point before patching
    orig_bytes = read_mem(pid, main_text_hook_ptr, 7)
    expected = bytes([0x83, 0x87, 0x4C, 0x01, 0x00, 0x00, 0x02])
    print(f"Original bytes at hook: {' '.join(f'{b:02X}' for b in orig_bytes)}")
    if orig_bytes != expected:
        print(f"WARNING: Expected {' '.join(f'{b:02X}' for b in expected)}")
        print("Hook point may be incorrect, aborting.")
        sys.exit(1)

    print(f"Installing text hook at {hex(main_text_hook_ptr)}...")
    install_hook(pid, main_text_hook_ptr, hook_code_addr, text_ptr_addr)
    print("Hook installed! Ready.\n")

    # Main loop
    last_text = ""
    last_email_text = ""

    try:
        while True:
            # Main text
            text_lookup = read_dword(pid, text_ptr_addr)
            if text_lookup:
                speaker, text = extract_mages_string(pid, text_lookup, mapping, with_speaker=True)
                if text and text != last_text:
                    last_text = text
                    output = f"{speaker}: {text}" if speaker else text
                    print(output)
                    copy_to_clipboard(output)

            # Email text
            try:
                phone_state_ptr = read_dword(pid, phone_data_ptr)
                phone_state = read_dword(pid, phone_state_ptr + 0x6A48)

                unk2_index = 0
                if phone_state in (4, 5, 27):  # SENT, RCVD, RCVD_RESPONDABLE
                    unk2_index = read_dword(pid, read_dword(pid, phone_data_ptr) + 0x6A5C)
                elif phone_state == 22:  # SENDABLE
                    unk2_index = read_dword(pid, read_dword(pid, phone_data_ptr) + 0x6A84)
                else:
                    phone_state = 0

                if phone_state:
                    unk1 = read_dword(pid, unk1_counter_ptr)
                    unk2 = read_dword(pid, unk2_email_data_ptr + (string_lookup_scalar * unk2_index))
                    contact, _ = extract_mages_string(
                        pid, find_email_text(pid, unk1, unk2 + 1, unk3_find_email_ptr), mapping)
                    subject, _ = extract_mages_string(
                        pid, find_email_text(pid, unk1, unk2, unk3_find_email_ptr), mapping)
                    body, _ = extract_mages_string(
                        pid, find_email_text(pid, unk1, unk2 + 2, unk3_find_email_ptr), mapping)

                    email_output = f"[Email] {'Recipient' if phone_state in (4, 22) else 'Sender'}: {contact}\nSubject: {subject}\nBody: {body}"
                    if email_output != last_email_text:
                        last_email_text = email_output
                        print(email_output)
                        copy_to_clipboard(email_output)
            except:
                pass

            time.sleep(0.1)
    except KeyboardInterrupt:
        print("\nStopped.")

if __name__ == "__main__":
    main()
