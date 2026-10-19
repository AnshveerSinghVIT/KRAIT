/*
  Template for an identity rule. Copy, fill in the driver's distinctive
  vendor strings / version info, test against the benign baseline, then move
  the file to rules/accepted/ once reviewed. This template only matches its
  own placeholder marker, so it never fires on real drivers.
*/
rule Template_KnownVulnerableDriver_Identity
{
    meta:
        description = "TEMPLATE: identifies a specific known-vulnerable driver by vendor strings"
        reference   = "replace with advisory / CVE / LOLDrivers entry"
        author      = "replace with reviewer"
        date        = "2026-10-19"
        confidence  = "low"

    strings:
        $placeholder = "DRIVER_GUARDIAN_TEMPLATE_PLACEHOLDER" ascii wide

    condition:
        uint16(0) == 0x5A4D and $placeholder
}
