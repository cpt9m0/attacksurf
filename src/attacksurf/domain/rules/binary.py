"""Binary hardening rules (#102): exploit mitigations for ELF, PE, and Mach-O executables."""

from attacksurf.domain.findings import Severity
from attacksurf.domain.rules.catalog import Rule

NO_PIE = Rule(
    id="binary.hardening.no_pie",
    title="Binary is not compiled as Position-Independent Executable (PIE)",
    description=(
        "The executable lacks Position-Independent Executable (PIE) flags, forcing the OS to load "
        "its code segment at a fixed virtual address and weakening Address Space Layout "
        "Randomization (ASLR)."
    ),
    default_severity=Severity.LOW,
    remediation=(
        "Recompile and link $target with position-independent flags (-fPIE -pie for ELF, or "
        "modern linker defaults without -no_pie for Mach-O)."
    ),
    references=(
        "https://owasp.org/www-project-mobile-app-security/",
        "https://en.wikipedia.org/wiki/Position-independent_code#Position-independent_executables",
    ),
)

NO_NX = Rule(
    id="binary.hardening.no_nx",
    title="Binary lacks Non-Executable Stack / DEP (NX) protection",
    description=(
        "The binary permits memory pages such as the stack or heap to be both writable and "
        "executable (missing GNU_STACK NX on ELF or IMAGE_DLLCHARACTERISTICS_NX_COMPAT on PE), "
        "making code-injection exploits easier."
    ),
    default_severity=Severity.LOW,
    remediation=(
        "Enable non-executable memory protections for $target (-Wl,-z,noexecstack on ELF, or "
        "/NXCOMPAT on Windows/PE)."
    ),
    references=("https://en.wikipedia.org/wiki/Executable_space_protection",),
)

NO_RELRO = Rule(
    id="binary.hardening.no_relro",
    title="ELF binary has no RELRO protection",
    description=(
        "The dynamically linked ELF binary has no PT_GNU_RELRO segment, leaving ELF metadata and "
        "the Global Offset Table (GOT) writable at runtime."
    ),
    default_severity=Severity.LOW,
    remediation="Link $target with full RELRO enabled (-Wl,-z,relro,-z,now).",
    references=(
        "https://www.redhat.com/en/blog/hardening-elf-binaries-using-relocation-read-only-relro",
    ),
)

PARTIAL_RELRO = Rule(
    id="binary.hardening.partial_relro",
    title="ELF binary has only partial RELRO protection",
    description=(
        "The ELF binary enables PT_GNU_RELRO without immediate binding (BIND_NOW), so lazy-bound "
        "GOT entries (.got.plt) remain writable at runtime and can be overwritten in "
        "memory-corruption exploits."
    ),
    default_severity=Severity.INFO,
    remediation="Link $target with immediate binding (-Wl,-z,relro,-z,now) for full RELRO.",
    references=(
        "https://www.redhat.com/en/blog/hardening-elf-binaries-using-relocation-read-only-relro",
    ),
)

NO_STACK_CANARY = Rule(
    id="binary.hardening.no_stack_canary",
    title="ELF binary has no stack canary protection",
    description=(
        "No stack-smashing protection symbols (__stack_chk_fail / __stack_chk_guard) were "
        "detected in the ELF binary, leaving stack buffer overflows unmitigated before return."
    ),
    default_severity=Severity.LOW,
    remediation=(
        "Compile $target with stack protector enabled (-fstack-protector-strong or "
        "-fstack-protector-all)."
    ),
    references=("https://gcc.gnu.org/onlinedocs/gcc/Instrumentation-Options.html",),
)

NO_FORTIFY = Rule(
    id="binary.hardening.no_fortify",
    title="ELF binary does not use FORTIFY_SOURCE protections",
    description=(
        "No fortified libc symbol references (*_chk) were observed in the ELF binary. While small "
        "or non-libc binaries may not call fortified functions, production binaries compiled "
        "without _FORTIFY_SOURCE miss compile- and runtime-time bounds checks on common "
        "memory/string APIs."
    ),
    default_severity=Severity.INFO,
    remediation=(
        "Compile $target with optimization (-O2 or higher) and -D_FORTIFY_SOURCE=2 (or 3) "
        "where supported by the target libc."
    ),
    references=("https://www.gnu.org/software/libc/manual/html_node/Source-Fortification.html",),
)

UNSAFE_RPATH = Rule(
    id="binary.hardening.unsafe_rpath",
    title="ELF binary defines an unsafe RPATH or RUNPATH",
    description=(
        "The ELF binary embeds an RPATH or RUNPATH entry ($paths) that references an empty, "
        "relative, parent-traversal, or world-writable directory, which can permit shared-library "
        "hijacking at load time."
    ),
    default_severity=Severity.LOW,
    remediation=(
        "Remove unsafe RPATH/RUNPATH entries ($paths) from $target and use absolute system library "
        "paths or properly anchored $$ORIGIN paths without traversal."
    ),
    references=("https://cwe.mitre.org/data/definitions/426.html",),
)

NO_DYNAMIC_BASE = Rule(
    id="binary.hardening.no_dynamic_base",
    title="PE binary does not enable ASLR (DYNAMICBASE)",
    description=(
        "The PE binary lacks IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE, disabling Address Space Layout "
        "Randomization (ASLR) and loading the module at a predictable base address."
    ),
    default_severity=Severity.LOW,
    remediation="Link $target with /DYNAMICBASE enabled.",
    references=(
        "https://learn.microsoft.com/en-us/cpp/build/reference/dynamicbase-use-address-space-layout-randomization",
    ),
)

NO_HIGH_ENTROPY_VA = Rule(
    id="binary.hardening.no_high_entropy_va",
    title="64-bit PE binary does not enable High-Entropy ASLR",
    description=(
        "The 64-bit PE binary enables or targets 64-bit addressing without "
        "IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA, reducing the entropy available for ASLR."
    ),
    default_severity=Severity.INFO,
    remediation="Link $target with /HIGHENTROPYVA alongside /DYNAMICBASE.",
    references=(
        "https://learn.microsoft.com/en-us/cpp/build/reference/highentropyva-support-64-bit-aslr",
    ),
)

NO_CFG = Rule(
    id="binary.hardening.no_cfg",
    title="PE binary does not enable Control Flow Guard (CFG)",
    description=(
        "The PE binary lacks IMAGE_DLLCHARACTERISTICS_GUARD_CF, disabling Control Flow Guard "
        "indirect-call target validation."
    ),
    default_severity=Severity.INFO,
    remediation="Compile and link $target with /guard:cf.",
    references=("https://learn.microsoft.com/en-us/windows/win32/secbp/control-flow-guard",),
)

UNSIGNED = Rule(
    id="binary.hardening.unsigned",
    title="Binary is not digitally signed",
    description=(
        "The binary carries no embedded Authenticode or Apple code signature, preventing "
        "operating-system and user verification of publisher identity and binary integrity."
    ),
    default_severity=Severity.INFO,
    remediation="Sign $target with an appropriate Authenticode or Apple Developer ID certificate.",
    references=("https://cwe.mitre.org/data/definitions/345.html",),
)

NO_HARDENED_RUNTIME = Rule(
    id="binary.hardening.no_hardened_runtime",
    title="Mach-O binary does not enable Hardened Runtime",
    description=(
        "The Mach-O binary's code signature lacks the CS_RUNTIME flag (Hardened Runtime) or is "
        "unsigned, leaving it exposed to dylib injection, DYLD environment variable hijacking, and "
        "task-port attachment."
    ),
    default_severity=Severity.LOW,
    remediation="Sign $target with Hardened Runtime enabled (codesign --options runtime).",
    references=("https://developer.apple.com/documentation/security/hardened-runtime",),
)

GET_TASK_ALLOW = Rule(
    id="binary.hardening.get_task_allow",
    title="Mach-O binary enables get-task-allow entitlement",
    description=(
        "The Mach-O binary is signed with the get-task-allow debugging entitlement, permitting "
        "other processes owned by the user to attach a debugger and inspect or modify process "
        "memory."
    ),
    default_severity=Severity.LOW,
    remediation=(
        "Remove the get-task-allow / com.apple.security.get-task-allow entitlement from release "
        "builds of $target and re-sign with a distribution profile."
    ),
    references=(
        "https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_get-task-allow",
    ),
)

KNOWN_VULNERABLE_COMPONENT = Rule(
    id="binary.components.known_vulnerable",
    title="Native binary embeds or links a component with known vulnerabilities",
    description=(
        "An embedded version string or versioned library SONAME inside the binary matches known "
        "CVEs in the local NVD, CISA KEV, and FIRST EPSS vulnerability catalog. Confidence is "
        "medium for embedded version banners and low for SONAME-derived versions, as distribution "
        "packages may backport fixes."
    ),
    default_severity=Severity.MEDIUM,
    remediation=(
        "Verify whether $product $version used in $target is patched against $cve_summary, "
        "prioritising any CISA KEV entries, and rebuild or relink against a supported fixed "
        "release."
    ),
    references=(
        "https://nvd.nist.gov/",
        "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "https://www.first.org/epss/",
    ),
)

BINARY_RULES: tuple[Rule, ...] = (
    NO_PIE,
    NO_NX,
    NO_RELRO,
    PARTIAL_RELRO,
    NO_STACK_CANARY,
    NO_FORTIFY,
    UNSAFE_RPATH,
    NO_DYNAMIC_BASE,
    NO_HIGH_ENTROPY_VA,
    NO_CFG,
    UNSIGNED,
    NO_HARDENED_RUNTIME,
    GET_TASK_ALLOW,
    KNOWN_VULNERABLE_COMPONENT,
)
