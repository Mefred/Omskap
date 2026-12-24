"""Bounded x86-64 execution for Linux ELF function probes. No OS emulation."""
import json
import struct
import sys
from unicorn import (Uc, UC_ARCH_X86, UC_MODE_64, UC_PROT_READ, UC_PROT_EXEC,
                     UC_PROT_WRITE, UC_HOOK_CODE, UC_HOOK_INSN, UC_HOOK_INTR,
                     UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE)
from unicorn.x86_const import (UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX,
                               UC_X86_REG_RCX, UC_X86_REG_R8, UC_X86_REG_R9,
                               UC_X86_REG_RAX, UC_X86_REG_RSP, UC_X86_REG_RIP,
                               UC_X86_INS_SYSCALL, UC_X86_INS_SYSENTER)

STACK, DATA, STOP = 0x70000000, 0x10000000, 0x60000000
SP = STACK + 65536 - 8
ARGS = (UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX,
        UC_X86_REG_RCX, UC_X86_REG_R8, UC_X86_REG_R9)
request = json.load(sys.stdin)
image = open("input.bin", "rb").read()
if image[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", image, 18)[0] != 62:
    raise ValueError("Expected a little-endian x86-64 ELF")
phoff, = struct.unpack_from("<Q", image, 32)
size, count = struct.unpack_from("<HH", image, 54)
if size != 56 or count > 512:
    raise ValueError("Unsupported program header layout")
cpu = Uc(UC_ARCH_X86, UC_MODE_64)
total = 0
for i in range(count):
    kind, flags, offset, va, _, length, mem, _ = struct.unpack_from("<II6Q", image, phoff+i*size)
    if kind != 1 or not mem:
        continue
    start = va & ~4095
    end = (va + mem + 4095) & ~4095
    total += end - start
    if total > 64*1024*1024 or length > mem or offset + length > len(image):
        raise ValueError("Invalid or oversized load segment")
    cpu.mem_map(start, end-start, UC_PROT_READ | (UC_PROT_EXEC if flags & 1 else 0))
    cpu.mem_write(va, image[offset:offset+length])
cpu.mem_map(STACK, 65536, UC_PROT_READ | UC_PROT_WRITE)
cpu.mem_map(DATA, 4096, UC_PROT_READ | UC_PROT_WRITE)
cpu.mem_map(STOP, 4096, UC_PROT_EXEC)
def forbidden(*_):
    raise ValueError("System calls and interrupts are unsupported")
process = request["process"]
def syscall(uc, _):
    global status
    if not process or uc.reg_read(UC_X86_REG_RAX) not in (60, 231):
        forbidden()
    status = uc.reg_read(UC_X86_REG_RDI) & 255
    uc.emu_stop()
cpu.hook_add(UC_HOOK_INSN, syscall, None, 1, 0, UC_X86_INS_SYSCALL)
cpu.hook_add(UC_HOOK_INSN, forbidden, None, 1, 0, UC_X86_INS_SYSENTER)
cpu.hook_add(UC_HOOK_INTR, forbidden)
def check_buffer(uc, access, address, size, value, user):
    if process or address + size > DATA + 256:
        raise ValueError("Access beyond test buffer")
cpu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, check_buffer, None, DATA, DATA+4095)
path = []
def record(uc, ip, size, _):
    path.append(ip)
if request["trace"]:
    cpu.hook_add(UC_HOOK_CODE, record)
initial = cpu.context_save()
results = []
for case in request["cases"]:
    cpu.context_restore(initial)
    cpu.mem_write(STACK, bytes(65536))
    status = None
    if not process:
        cpu.mem_write(SP, struct.pack("<Q", STOP))
    cpu.mem_write(DATA, struct.pack("<64I", *case["words"]) + bytes(4096-256))
    for reg, value in zip(ARGS, case["args"]):
        cpu.reg_write(reg, value)
    cpu.reg_write(UC_X86_REG_RSP, SP+8 if process else SP)
    cpu.emu_start(request["entry"], STOP, timeout=500000, count=50000)
    if process:
        if status is None:
            raise ValueError("No exit within process budget")
        results.append({"result": status, "words": []})
        continue
    if cpu.reg_read(UC_X86_REG_RIP) != STOP or cpu.reg_read(UC_X86_REG_RSP) != SP+8:
        raise ValueError("Probe failed to return with balanced stack within budget")
    results.append({"result": cpu.reg_read(UC_X86_REG_RAX),
                    "words": struct.unpack("<64I", cpu.mem_read(DATA, 256))})
json.dump({"path": path, "results": results}, sys.stdout)
