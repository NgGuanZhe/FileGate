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
