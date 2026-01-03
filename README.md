# mseries-audit
Apple M series hardware security audit tool

`go build -o mseries-audit`

`./mseries-audit`

## M1 / M2 / M3 (Legacy & Standard)

These chips share the ARMv8 architecture. While highly secure, they lack the hardware-level memory tagging and DMP gating found in newer silicon.

```
--- M-SERIES ELITE SECURITY AUDIT (V5.8.0) ---
Hardware: Apple M3 Max
Last Memory Flush: 0 days ago
------------------------------------------------------------
Architecture Level:                  ⚠  ARMv8.6-A
Memory Tagging (MTE):                ✘  Unsupported (Pre-M4)
Pointer Authentication (PAC):        ✔  Active (ARMv8.3+)
Memory Encryption (MET):             ✔  Active (AES-XTS)
GoFetch (DMP) Mitigation:            ✘  VULNERABLE (GoFetch)
Secure Enclave (SEP):                ✔  Provisioned
Disk Encryption (FileVault):         ✔  On
Secure Boot / SIP Policy:            ✔  Full Security
External Network Audit:              ✔  No suspicious traffic
------------------------------------------------------------
Audit Complete.
```

## M4 (Current High-Security)

The M4 introduced ARMv9, allowing for the "System Only" MTE mode. It also includes the first hardware-level fix for the GoFetch (DMP) vulnerability.

```
--- M-SERIES ELITE SECURITY AUDIT (V5.8.0) ---
Hardware: Apple M4 Pro
Last Memory Flush: 0 days ago
------------------------------------------------------------
Architecture Level:                  ✔  ARMv9.2-A
Memory Tagging (MTE):                ⚠  System Only (M4)
Pointer Authentication (PAC):        ✔  Active (ARMv8.3+)
Memory Encryption (MET):             ✔  Active (AES-XTS)
GoFetch (DMP) Mitigation:            ✔  Hardware Gated
Secure Enclave (SEP):                ✔  Provisioned
Disk Encryption (FileVault):         ✔  On
Secure Boot / SIP Policy:            ✔  Full Security
External Network Audit:              ✔  No suspicious traffic
------------------------------------------------------------
Audit Complete.
```

## M5 (The 2026 Gold Standard)

The M5 utilizes ARMv9.4. Its standout feature is Native Always-On MTE, meaning memory tagging is enforced for all processes, not just the system kernel.

```
--- M-SERIES ELITE SECURITY AUDIT (V5.8.0) ---
Hardware: Apple M5 Ultra
Last Memory Flush: 0 days ago
------------------------------------------------------------
Architecture Level:                  ✔  ARMv9.4-A
Memory Tagging (MTE):                ✔  Native (M5 Always-On)
Pointer Authentication (PAC):        ✔  Active (ARMv8.3+)
Memory Encryption (MET):             ✔  Active (AES-XTS)
GoFetch (DMP) Mitigation:            ✔  Hardware Gated
Secure Enclave (SEP):                ✔  Provisioned
Disk Encryption (FileVault):         ✔  On
Secure Boot / SIP Policy:            ✔  Full Security
External Network Audit:              ✔  No suspicious traffic
------------------------------------------------------------
Audit Complete.
```
