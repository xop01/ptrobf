# ptrobf

A Windows x64 sample of AES-128 single-block encryption with AES-NI, and of the
FS base register (FSGSBASE) as per-thread state.

- `encrypt_block` / `decrypt_block` in `instructions.asm` use the AES-NI
  instructions (`aesenc`, `aesdec`, ...). The program checks them against the
  FIPS 197 Appendix C.1 known answer before printing any row.
- The decryption key is never stored in a global variable: `run_demo` expands
  the key schedule on the stack and passes it to every call, and
  `protected_field<T>` keeps only the 16-byte ciphertext, decrypting on each
  `get()`.
- `read_thread_fs_base` reads the thread's FS base with `rdfsbase`.
  `swap_thread_fs_base` redirects it with `wrfsbase` to a local block, reads it
  back with `rdfsbase` and through `fs:[0]`, and restores the original value
  before any call. On x64 Windows the TEB is addressed through GS, not FS
  (`NtCurrentTeb` in winnt.h), so the redirect does not disturb OS thread state.

## Build and run

Open `ptrobf.sln` in Visual Studio 2022 (v143 toolset and a Windows SDK), or
from a Developer Command Prompt in this folder:

```bat
msbuild ptrobf.sln /p:Configuration=Release /p:Platform=x64
bin\x64\Release\ptrobf.exe
```

Exit status: `0` all checks passed, `1` mismatch, `2` required instruction
unavailable. AES-NI and FSGSBASE are checked at run time; without FSGSBASE the
encryption rows still run.
