# Native Binary Test Fixtures (#102)

Minimal ELF, PE, and Mach-O executables used to verify `binary-native` (LIEF) and `binary.native`
exploitation-mitigation rules. Never executed.

## ELF fixtures (`sample.c`)

Built on Ubuntu (`gcc 11.4.0`, `x86_64`):

```bash
gcc -O2 -fPIE -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack -fstack-protector-strong -D_FORTIFY_SOURCE=2 -s \
    tests/fixtures/binary_native/sample.c -o tests/fixtures/binary_native/elf_hardened

gcc -O0 -fno-PIE -no-pie -Wl,-z,norelro -Wl,-z,execstack -fno-stack-protector -U_FORTIFY_SOURCE \
    -Wl,-rpath,'$ORIGIN:.:/tmp/evil' \
    tests/fixtures/binary_native/sample.c -o tests/fixtures/binary_native/elf_unhardened

gcc -O2 -fPIE -pie -Wl,-z,relro,-z,lazy -Wl,-z,noexecstack -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
    tests/fixtures/binary_native/sample.c -o tests/fixtures/binary_native/elf_partial_relro

gcc -O2 -fPIE -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack -fstack-protector-strong -D_FORTIFY_SOURCE=2 -s \
    tests/fixtures/binary_native/sample_openssl.c -o tests/fixtures/binary_native/elf_openssl_1_0_2k
```

## PE and Mach-O fixtures (`build_pe_macho.py`)

Deterministic minimal PE32/PE32+ (including Authenticode `WIN_CERTIFICATE`) and thin/universal
Mach-O (including `LC_CODE_SIGNATURE` SuperBlob with `CS_RUNTIME` and `get-task-allow`
entitlements) generated with:

```bash
uv run python tests/fixtures/binary_native/build_pe_macho.py
```
