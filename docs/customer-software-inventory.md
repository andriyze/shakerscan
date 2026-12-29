# Review a customer software inventory

Use the customer's own software declarations alongside the services observed by ShakerScan.
This review works without a device worker, Nmap or an internet connection. The local engine
command uses the running API container and its existing pinned advisory snapshot.

## Generate and inspect a report

1. Open the asset or connected device and expand **Customer software inventory**. Copy the
   command for that target. The UUID labels the report. The operator is responsible for
   confirming that the supplied document really belongs to that asset.
2. On the engine host, place the file in a private directory and run the command. Use a
   different output filename to avoid overwriting the input. The example uses a sample UUID.

   ```sh
   umask 077
   shakerscan intel inventory 10000000-0000-4000-8000-000000000001 < sbom.json > inventory.json
   ```

   From a source checkout, use `./scanner.sh` in place of the installed engine launcher.
   With the source dependencies installed, the same review can run without Docker from the
   repository root using `python3 -m api.exposure.software_inventory_report TARGET_UUID`
   with the same input and output redirections.

3. Choose **Open inventory report** on that target and select `inventory.json`. The viewer
   checks the target UUID, displays the input digest and lets you search packages, identifiers
   and candidate CVEs. **Clear report** discards the local view. The on-disk report remains
   with the operator. Keep it private, since it contains product versions and package identifiers.

The viewer reads the report in memory without uploading it. No API route, scan, worker job,
target record, permission, finding or score is created or changed. The report carries a
SHA-256 digest of the exact input bytes for traceability. It is unsigned. Neither that digest
nor the target label authenticates the supplier or proves installation or network reachability.

## Accepted input

Supply one UTF-8 JSON object, up to 2 MiB, 32 levels deep and 2,000 package entries before
deduplication. Exact duplicates collapse. Distinct builds are preserved. The importer reads
these fields and ignores unrelated metadata, external links and embedded vulnerability claims.

| Format | Package fields |
| --- | --- |
| CycloneDX JSON | `metadata.component`, `components` and nested components. Reads name, version, manufacturer, publisher or supplier, PURL and CPE. |
| SPDX 2 JSON | `packages` with name, versionInfo, supplier and externalRefs of type purl, cpe22Type or cpe23Type. |
| Native JSON | `packages` with required name and optional version, vendor, purl and cpe strings. |

For example, a customer can provide a short list without generating a full SBOM.

```json
{
  "packages": [
    {"name": "Example", "vendor": "Vendor", "version": "1.2", "cpe": "cpe:/a:vendor:example:1.2"},
    {"name": "Example helper"}
  ]
}
```

This is a bounded reader for package fields. It does not certify an entire SBOM against its
schema. XML, archives, remote URLs and SPDX tag-value input are unsupported. Duplicate JSON
keys, malformed entries and unsupported PURL qualifiers reject the document. Supported simple
qualifiers are arch, os, distro, platform, goarch, goos, classifier, extension, type and checksum.
Remove credentials and private registry URLs before processing.

## Interpret the output

The command emits `shakerscan-software-inventory/v1` JSON. The generation time describes this
review. It says nothing about when a package was installed or last observed. Re-run the command
after changing the package list or updating the snapshot.

| Report status | Interpretation |
| --- | --- |
| `candidates` | Check the CVE, exact package build, vendor fixes and configuration. A product-name match alone is heuristic. |
| `no_match` | The snapshot knows the identity but returned no candidate for this version. Exposure remains possible. |
| `conflict` | Multiple CPEs or inconsistent versions need review. No candidate was assigned. |
| `version_unknown` | A comparable version was unavailable. |
| `unmapped` | No usable identity mapping exists in this snapshot. |
| `unavailable` | Advisory data could not be verified or loaded. |
| `limit_reached` | The comparison budget was insufficient. Review a smaller input. |

A declared CPE constrains matching to its part, vendor and product. Debian, RPM and APK PURLs
can use ShakerScan's existing curated package aliases. The report retains the supplied build
and shows the upstream version used for comparison separately. Other PURL ecosystems need
an explicit CPE for correlation. A bare product name can yield only heuristic candidates.
The command uses the default advisory ranges without opting into additional vendor ranges.
Each package displays up to 20 distinct candidate IDs. The report marks truncated results and
limits total review work to 100,000 indexed advisory IDs across packages.

Exit code 0 means a report was generated with an available snapshot. Check the per-package
statuses and truncation flags before drawing conclusions. Exit code 2 indicates invalid input
or arguments. Exit code 3 still produces the inventory but signals unavailable advisory data.
Launcher or container failures can also stop the command. Check stderr before using the output.
