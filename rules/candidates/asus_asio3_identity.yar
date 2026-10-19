/*
  Identity rule for the ASUS AsIO3 hardware-access driver.

  Status: CANDIDATE (informational). Review before moving to rules/accepted/,
  where a match would mark the driver known-vulnerable on its own.

  Basis: the AsIO driver family appears in public vulnerable-driver lists.
  A Driver Guardian deep scan of version 1.02.30 (sha256 a2a59a86...f9f9)
  found physical-memory mapping (MmMapIoSpace, ZwMapViewOfSection on
  \Device\PhysicalMemory), PCI config read/write and a process-notify callback
  reachable from its dispatch handlers with no catalogued access-control check.
  That is strong evidence but not proof: checks written inline (without an API
  call) are invisible to the analysis. Confirm the specific version against an
  advisory before accepting.

  The rule keys on identity (device name + version resource + vendor), not on
  imported APIs, so it does not fire on unrelated drivers that use the same
  kernel functions behind proper access control.
*/
rule Candidate_ASUS_AsIO3_Driver
{
    meta:
        description = "ASUS AsIO3 hardware-access driver (identity match)"
        reference   = "LOLDrivers / public vulnerable-driver lists: ASUS AsIO family"
        author      = "Driver Guardian (generated, needs analyst review)"
        date        = "2026-10-19"
        confidence  = "medium"
        sample_sha256 = "a2a59a86f8e57ebd0fa6ca5b4380cbc5263016b40974d944eb8702974870f9f9"

    strings:
        $dev_nt   = "\\Device\\Asusgio3" wide
        $dev_dos  = "\\DosDevices\\Asusgio3" wide
        $desc     = "AsIO3 Driver" wide
        $internal = "AsIO3" wide
        $vendor   = "Asustek Computer Inc." wide
        $pdb      = "AsIO3_64.sys.pdb" ascii

    condition:
        uint16(0) == 0x5A4D
        and ($dev_nt or $dev_dos)
        and $vendor
        and ($desc or $internal or $pdb)
}
