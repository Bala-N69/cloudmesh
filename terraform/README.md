# GCP Terraform plan lab

## Planned values unknown until apply

Terraform plan JSON can mark values in `change.after_unknown` that cannot be
resolved until apply. Sentinel now emits one MEDIUM review finding per resource
when selected security-relevant fields are unknown: firewall sources and allow
rules, VM public-IP configurations, bucket access protections, SQL networking
and recovery settings, and GKE control-plane allowlists. It reports only field
paths, never unknown or sensitive values. Try:

```bash
python3 cloudmesh_sentinel/cli.py examples/gcp-unknown-risk-plan.json --fail-on medium
```

The synthetic plan produces two MEDIUM findings and exits 1. A finding means
the plan does not establish whether the eventual value is safe or unsafe; it is
not a confirmed exposure. Known risk findings still appear independently.
This covers a focused field allowlist, not all provider attributes, and does
not resolve values or create infrastructure. See [Terraform's JSON change
representation](https://developer.hashicorp.com/terraform/internals/json-format).

Public ingress to selected management and datastore TCP ports now receives a
HIGH review finding, including ports 2375, 3306, 5432, 6379, 27017, 9200,
and 6443 alongside SSH/RDP. Port ranges are checked too. Other public ingress
remains MEDIUM unless another rule raises it. Try
`examples/gcp-database-firewall-risk-plan.json` with `--fail-on high`.
This is a static firewall-plan signal: target tags, priorities, routing, and
whether a service listens on the port are not resolved. The list is focused,
not exhaustive, and does not imply nonlisted ports are safe.

The scanner now reviews explicit Cloud Storage ACL resources as well as IAM.
It flags `allUsers`, `allAuthenticatedUsers`, and public predefined ACLs in
bucket, object, and default-object ACL plans. Try the synthetic
`examples/gcp-public-acl-risk-plan.json` with `--fail-on high`.
Cloud Storage ACL and IAM grants are separate; enabling uniform bucket-level
access disables ACL evaluation. This is a static plan review and cannot
resolve organization policy or final effective access. See
[Google Cloud Storage ACLs](https://docs.cloud.google.com/storage/docs/access-control/lists).

Malformed Terraform plan structure now fails with an actionable input error:
`resource_changes` must be a list of objects, each `change` must be an object,
and a supplied resource `type` must be a string. Single and batch scans produce
no partial report when a later resource is malformed. Missing optional fields
remain supported for the bundled synthetic examples. This is structural input
validation, not a complete Terraform plan schema validator.

GKE authorized control-plane networks are checked per configuration. An
explicit `0.0.0.0/0`, or multiple IPv4 CIDRs that together cover the same
range, produces one HIGH finding per cluster. Separate configurations are not
combined. Invalid supplied CIDRs fail the scan; missing/null values remain
unknown. This checks the planned allowlist, not effective reachability or
other cluster access controls.

This lab scans synthetic Terraform plan JSON locally. Python's standard
library is sufficient: no GCP project, Terraform installation, credentials,
deployment, or billing account is required for these examples.

## Run the scenarios

From the repository root:

```bash
python3 cloudmesh_sentinel/cli.py examples/gcp-network-risk-plan.json --format json
python3 cloudmesh_sentinel/cli.py examples/safe-plan.json --format json --fail-on medium
```

The network-risk fixture produces three HIGH findings: IPv6 SSH open to all
sources, an IPv4 TCP range including RDP (3389), and public unrestricted TCP.
The safe fixture produces zero findings under the implemented checks.

To exercise the failure gate:

```bash
python3 cloudmesh_sentinel/cli.py examples/gcp-network-risk-plan.json --fail-on high
```

This deliberately exits 1. In GitHub Actions the safe example must exit 0
and the risky example must exit exactly 1; a scanner error must fail the job.
The automated tests check JSON contents and both severity thresholds as well.

## Cloud SQL recovery and deletion-protection review

The scanner also reports one MEDIUM finding when
`settings[].deletion_protection_enabled` is explicitly `false`. This is the
Cloud SQL API-level deletion protection setting, distinct from Terraform's
top-level `deletion_protection` flag. Missing or null values are unknown, and
malformed non-boolean values fail input validation. The finding identifies a
planned setting; it does not establish whether an instance can currently be
deleted or whether other safeguards exist. It is independent of backup and
resource-deletion findings.

Reference: [Google provider Cloud SQL deletion protection](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/sql_database_instance).

To try the authorized-network check locally:

```bash
python3 cloudmesh_sentinel/cli.py examples/cloud-sql-split-allowlist.json --fail-on high
```

Expect exit 1 and two HIGH findings: the public IPv4 setting and the allowlist
that covers all IPv4 addresses. Remove either half of the allowlist in a copy:
only the public IPv4 finding remains. Sentinel combines known IPv4 ranges
within each IP configuration, never across configurations or instances.
Duplicate and overlapping ranges count only once. One allowlist finding is
reported per instance. It describes configured scope, not live access:
expiration times, routing, authentication, and effective reachability are
not evaluated. A disabled public IP does not erase the configured allowlist.
Missing/null values are unknown; malformed supplied ranges produce an input
error rather than a clean report. IPv6 ranges do not contribute to IPv4 coverage.

The public IPv4 check examines every IP configuration in the supplied settings.
If any configuration explicitly enables IPv4, Sentinel reports one HIGH finding
per instance, regardless of block order or repeated enabled values. All blocks
are still validated. This flags a planned setting, not proven network reachability.

Cloud SQL `backup_configuration.enabled` and `ip_configuration.ipv4_enabled`
must be booleans when non-null. Strings such as `"true"`/`"false"`, numeric
values, arrays, and objects fail with input error 2 and no partial report in
single or batch scans. All supplied configuration blocks are checked for these
types. Missing/null flags retain existing unknown-value behavior; valid public
IPv4 and disabled-backup findings retain their HIGH/MEDIUM severities. This is
not a complete validation of the provider's block structure or defaults.

The scanner emits one MEDIUM finding per `google_sql_database_instance` when
planned `settings[].backup_configuration[].enabled` is explicitly `false`.
This is a recovery-coverage review warning, not proof that all backups are
absent: external backup systems, retained backups, replica topology, and restore
testing are not evaluated. Missing, null, and unknown values are not inferred
as disabled. Deletion-only changes with no `after` state receive only the
existing deletion warning.

This finding fails `--fail-on medium`, but not `--fail-on high` on its own.
Public IPv4 and replacement findings remain independent. No cloud access is
needed; the rule only reads the supplied plan JSON.

Reference: [Google provider Cloud SQL backup configuration](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/sql_database_instance#backup_configuration).

## Output contract

Cloud Storage `uniform_bucket_level_access` must be a boolean when non-null.
Strings such as `"false"`, numbers, arrays, and objects produce input error 2
with no partial report in single or batch scans. Boolean `false` still produces
the MEDIUM uniform-access warning; true, missing, and null retain existing
behavior. This validates the supplied flag, not effective bucket permissions
or organization policy. Deletion/replacement warnings remain independent.

Cloud Storage bucket review also checks explicit `public_access_prevention` and
`soft_delete_policy` plan values. A change from `enforced` to `inherited`
public access prevention produces a MEDIUM review finding because protection
then depends on organization policy;
it does **not** prove the bucket is publicly accessible. A soft-delete retention
duration of `0` produces a separate MEDIUM finding because newly deleted data
will not be recoverable through soft delete. This can be intentional for
temporary data or cost control. `enforced`, positive retention, missing, and
null values do not trigger either finding; unchanged or newly inherited
prevention is not flagged. The scanner does not infer defaults
or query organization policy. Invalid prevention values, malformed policy
blocks, and non-integer or negative retention values fail the scan without a
partial report. Try the synthetic example:

```bash
python3 cloudmesh_sentinel/cli.py examples/gcp-storage-risk-plan.json --fail-on medium
```

References: [Cloud Storage public access prevention](https://docs.cloud.google.com/storage/docs/public-access-prevention),
[Cloud Storage soft delete](https://docs.cloud.google.com/storage/docs/soft-delete).

Resource `change.after` must be an object or null when supplied. Booleans,
numbers, strings, and arrays (including empty values) cause input error 2
without a partial report in single or batch scans. This validation applies
even to resource types without specific scanner rules. Null, missing, and
empty-object states retain existing behavior; deletion-only resources with
null state still produce their deletion finding. This checks the state shape,
not whether all provider-required fields are present or Terraform values resolved.

Explicit resource `change.actions` must be a list of strings. Scalar values
such as `"delete"`, null, and non-string members cause input error 2, not a
clean result that misses deletion risk. Single and batch scans emit no partial
report on this error. Both replacement orderings (`delete, create` and
`create, delete`) remain HIGH findings. Missing or empty action lists retain
compatibility with minimal fixtures; this check validates shape, not the full
Terraform action vocabulary or plan schema.

- `--format text` is the existing default human-readable report.
- `--format json` emits schema version 1, a summary with `total`, `MEDIUM`,
  and `HIGH` counts, and findings with `severity`, `address`, and `message`.
- `--fail-on none` (default) keeps completed scans informational.
- `--fail-on high` rejects HIGH findings; `--fail-on medium` rejects both levels.
- Exit 0 means below the selected threshold, exit 1 means policy failure,
  and exit 2 means an input or argument error. Input errors go to stderr.

## Firewall coverage and limits

Compute Engine network interfaces and their IPv4/IPv6 access configuration
blocks must be lists of objects when supplied. Malformed values fail with
exit 2 and no partial report in single or batch scans. Every block is validated,
even after a public-IP configuration is found. Missing/null/empty lists remain
accepted as absent or unknown. Multiple public configurations still produce
only one HIGH public-IP finding per instance; this does not prove reachability.

Cloud SQL `settings`, `backup_configuration`, and `ip_configuration` must be
lists of objects when supplied. Malformed blocks, including false, empty strings,
and empty objects, fail with exit 2 and no partial single or batch report in any
format. Missing, null, and empty lists remain supported as unknown/absent values,
not evidence of secure configuration. Existing backup and public-IP checks remain.

Terraform resource addresses, when supplied, must be nonempty strings (not
whitespace-only). Invalid addresses fail single and batch scans with exit 2
and no partial report in any format, even for resources without risk findings.
This keeps resource identities usable by report consumers and comparisons.
Missing addresses retain the legacy `unknown resource` fallback for synthetic
fixtures; valid addresses are preserved without trimming or rewriting.

For security-tool exports of GCP results, use `--format sarif` on single scans
or mixed batches. This preserves severity gates and references input-plan JSON
files, not original HCL lines. See the [SARIF guide](../docs/sarif.md).

Firewall `allow` must be a list of objects when supplied. Malformed values
(including `false`, empty strings, and empty objects) produce input error 2,
not a clean scan. This shape validation also applies to disabled and egress
rules. Missing, null, and empty lists remain supported; valid disabled and
egress rules remain excluded from public-ingress findings. Single and batch
scans emit no partial report on this error.

Evaluated ingress allow rules require non-null `source_ranges` to be a list of
valid IP-network strings. A scalar such as `"0.0.0.0/0"`, non-string entries,
or invalid IP/prefix values cause input error 2 with no partial report, including
batch scans. Error messages do not echo the supplied range. Missing/null/empty
lists remain unknown and are not inferred as public. Host bits are normalized
as before; equivalent public ranges are deduplicated. Disabled, egress, and
deny-only rules are still skipped. This does not infer effective reachability.

For evaluated ingress allow rules, non-null `ports` must be a list of strings,
such as `["22", "443"]`, not a scalar `"22"`. Invalid list shapes or non-string
members cause input error 2 and no partial report, preventing character-by-character
interpretation from understating admin-port risks. For evaluated TCP (`tcp` or
`6`) rules, strings must be decimal ports or inclusive `start-end` ranges within
1–65535; malformed or descending ranges also fail rather than being silently
ignored. Missing/null/empty port lists retain unrestricted-TCP behavior.
Disabled and egress rules remain skipped; this is not full provider validation.

Evaluated ingress `allow.protocol` values must be nonempty strings. Malformed
values such as booleans, numbers, null, arrays, or objects produce input error
2 rather than being coerced into protocol names. An omitted protocol retains
the synthetic examples' TCP default; valid non-TCP strings remain supported.

The scanner detects all-source ranges (`0.0.0.0/0` and `::/0`), including
multiple CIDRs that together cover an entire address family, on enabled
ingress allow rules. IPv4 and IPv6 ranges are evaluated separately; overlapping
ranges do not duplicate findings. TCP ports 22 and 3389, inclusive ranges
containing them, unrestricted TCP, and the `all` protocol are HIGH.
Other public ingress allow rules are MEDIUM. Numeric TCP protocol `6` is
supported. Disabled, egress, and deny-only rules do not generate this finding;
deletions still generate the separate deletion warning.

This checks configuration, not effective network reachability. It does not
resolve rule priority, targets, hierarchical firewall policies, or unknown
Terraform values. Missing source ranges are not inferred as public; unresolved
values need manual review. Existing minimal fixtures without a protocol are
treated as TCP for compatibility. Inputs are assumed to be Terraform-shaped
JSON; this is not a complete Terraform schema validator.

Explicit non-null firewall `disabled` values must be JSON booleans. Strings
such as `"false"`, numbers, arrays, and objects cause input error 2 with no
report, rather than potentially hiding a public-ingress warning. Only `true`
skips the rule as disabled. Missing/null values retain the existing behavior:
the scanner evaluates explicit public ranges but does not resolve unknown
Terraform values. Validation also applies to egress and deny-only rules.

The other scanner rules cover public compute addresses, storage IAM, broad
service-account roles, Cloud SQL public IPv4, GKE control-plane exposure, and
resource deletion/replacement. These are a limited set of heuristics, not a
compliance assessment. Keep real plans and secrets out of the repository.

Project IAM member and binding resources are also flagged HIGH when their
planned `after` values include `allUsers` or `allAuthenticatedUsers`, regardless
of role. The latter is not limited to your organization. This flags a risky
configuration attempt; it does not assert that Google accepts the binding or
that organization policies permit access. Unknown members are not inferred.
Deleting a public
binding produces the existing deletion warning, not a new public-access warning.

References: [Google provider firewall resource](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/compute_firewall)
and [Google IAM principals](https://docs.cloud.google.com/iam/docs/principals-overview).

## Compute Engine external IP coverage

The public-IP rule flags a nonempty `access_config` (IPv4) or
`ipv6_access_config` (IPv6) list on any planned Compute Engine network interface
as HIGH. An access block is sufficient even when the assigned address is not
known until apply. Dual-stack instances and multiple external interfaces produce
one public-IP finding per instance, not one per address.

Missing, null, or empty access lists are not inferred as public. Internal IPv6
addresses alone do not trigger the rule. Deletion-only changes with no planned
`after` state produce only the existing deletion warning. This checks planned
external access configuration, not actual reachability through firewalls or
routes, and does not resolve Terraform unknown values.

Reference: [Google provider Compute Engine instance](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/compute_instance).

## Full IAM policies and service-account keys

Project and storage-bucket IAM member/binding checks validate explicit `member`
as a string and `members` as a list of strings. A scalar `"allUsers"` in
`members` now causes input error 2 instead of potentially missing public access.
Single and batch scans produce no partial report on invalid types. Null/missing
fields remain unknown; empty lists are accepted. Duplicate principals do not
duplicate findings. This validates value shapes, not principal syntax or
effective permissions. Embedded full-policy binding validation remains separate.

```bash
python3 cloudmesh_sentinel/cli.py examples/gcp-identity-risk-plan.json --format markdown --fail-on high
```

This synthetic example emits four HIGH findings and exits 1:

- Public members in `google_project_iam_policy.policy_data`.
- Owner/Editor granted to a service account in the project policy.
- Public members in `google_storage_bucket_iam_policy.policy_data`.
- A `google_service_account_key` create action.

The scanner parses the JSON string in the planned `after.policy_data` and
checks bindings. Each policy emits at most one public and one privileged-role
finding. Conditions are not evaluated; a conditional grant still warrants
review. Malformed policy JSON, duplicate keys, or invalid binding shapes cause
exit 2 without a report. Missing/null policy data is unknown and not inferred.
Deletion-only changes receive the existing deletion finding. Key replacement
emits both replacement and key-creation findings; no-op keys are not flagged.
The key check covers generated and uploaded keys and does not read key material.
These are review policies, not proof of effective access or provider acceptance.

Reference: [Google service account key resource](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/google_service_account_key).
