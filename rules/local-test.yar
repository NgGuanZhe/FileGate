// FileGate local test rules.
// Quarantine-path test: no carve-out token in the name, so a hit is treated as
// malware-class. Create a file containing the marker string and the watcher
// should quarantine it (proves the whole pipeline without real malware).
rule FILEGATE_Quarantine_Test
{
    meta:
        description = "FileGate self-test rule - matches the marker string"
        author = "FileGate"
    strings:
        $marker = "FILEGATE_QUARANTINE_TEST"
    condition:
        $marker
}

// Log-only carve-out test: name carries a Hacktool token, so a hit is logged
// but the file stays. Used to verify the crack-tolerance policy.
rule FILEGATE_Hacktool_Test
{
    meta:
        description = "FileGate self-test rule for the hacktool carve-out path"
        author = "FileGate"
    strings:
        $marker = "FILEGATE_HACKTOOL_TEST"
    condition:
        $marker
}
