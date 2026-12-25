# Kubernetes lab

The JSON RBAC scanner now reviews `ClusterRole` grants on non-resource API
paths. A `*` or `/*` path is HIGH; narrower suffix globs are MEDIUM; an exact
path such as `/healthz` is not flagged by this rule. `Role` objects cannot
grant non-resource URL permissions. Try the synthetic
`examples/kubernetes-rbac-urls-risky.json` with `--input-kind kubernetes
--fail-on high`. This checks the grant text only; it does not resolve bindings
or actual access. Kubernetes documents `*` as a suffix glob for these paths:
[RBAC non-resource URLs](https://kubernetes.io/docs/reference/access-authn-authz/rbac/).

NetworkPolicy label selectors are now checked for valid `matchLabels` and
`matchExpressions` structure before findings are produced. Malformed nested
peer selectors fail the whole scan with exit 2 instead of silently looking
like a narrow rule. This includes invalid operators and value-list shapes.
The check does not resolve labels against actual Pods or namespaces, nor does
it replace Kubernetes API schema validation. See
[Kubernetes label selectors](https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/).

The JSON scanner reports an explicitly projected service-account token even
when `automountServiceAccountToken: false` is set. That setting disables the
automatic mount, but an explicit `projected.sources.serviceAccountToken` still
requests a token. Try `examples/kubernetes-projected-token.json` with
`--input-kind kubernetes --fail-on medium`. The result is a review prompt, not
proof that a container can read the volume or that the token can access an API.
See [Kubernetes projected volumes](https://kubernetes.io/docs/concepts/storage/projected-volumes/).

## Optional resource-budget audit

Run the scanner with `--check-resource-budgets` to review explicit CPU,
memory, and local ephemeral-storage budgets in regular and init containers:

```bash
python3 cloudmesh_sentinel/cli.py examples/kubernetes-budget-risky.json --input-kind kubernetes --check-resource-budgets --fail-on medium
```

The synthetic example has no ephemeral-storage request or limit, so this
command reports one MEDIUM finding and exits 1. Without the opt-in flag, the
same file has no budget finding. Mixed batches accept the same flag and apply
it only to Kubernetes inputs. The audit expects requests for CPU, memory, and
ephemeral storage, plus limits for memory and ephemeral storage. It deliberately
does not require CPU limits, which can throttle applications. Ephemeral
containers are excluded because Kubernetes does not allow resource allocations
on them. See [Kubernetes resource management](https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/)
and [ephemeral container restrictions](https://kubernetes.io/docs/concepts/workloads/pods/ephemeral-containers/).

This is a static presence check, not a Kubernetes quantity parser or a
capacity recommendation. A namespace `LimitRange` or admission policy may
inject defaults at runtime that are not visible in the input JSON; the
scanner does not query a cluster. Supplied required quantities must be
nonempty strings or positive numbers, but units and request-to-limit ratios
are not evaluated. Select budgets from actual workload measurements.

Single and batch terminal reports escape control characters in workload and
container names so they cannot insert fake finding lines or terminal commands.
Machine-readable reports preserve original values. See [report safety](../docs/reports.md#terminal-text-safety).

Kubernetes single and mixed-batch scans support `--format sarif` for security
tooling. Reports retain workload/container identity and input JSON file locations
without guessing YAML line numbers. Existing severity gates remain enforced.
See the [SARIF export guide](../docs/sarif.md) for examples and limitations.
Use `--source-root .` from the repository root for portable SARIF file locations
and fingerprints without the machine-specific checkout prefix.

The JSON scanner flags container images with no tag or an explicit `latest` tag
as MEDIUM findings, including init and ephemeral containers. Such references
can resolve to different code on a later pull. A registry port is not mistaken
for an image tag. Versioned tags are allowed but can still be republished;
pinning a trusted `@sha256:` digest gives stronger reproducibility. This is a
static reference check, not registry verification or image vulnerability
scanning. Missing image fields remain outside this check; supplied image fields
must be nonempty strings.

Try the focused synthetic example locally:

```bash
python3 cloudmesh_sentinel/cli.py examples/kubernetes-image-drift.json --input-kind kubernetes --fail-on medium
```

It reports one MEDIUM finding and exits 1 at that threshold. The image uses
`example.invalid`; the scanner does not pull it or contact a registry.

Saved Kubernetes JSON scan reports can be compared for new, resolved, and
unchanged findings using the [comparison command](../docs/comparison.md).
Regular scanning and all existing security gates remain unchanged.
Comparison summaries include each workload source, its change counts, and
current HIGH/MEDIUM counts; clean sources remain visible in batch summaries.

This directory contains a secure, local-first Kubernetes deployment for
CloudMesh. It is a learning and validation environment: applying it requires a
cluster you control, but creating or reading these files does not use a cloud
account.

The JSON NetworkPolicy scanner also reviews empty peer selectors. A peer of
`{}` can match all pods in all namespaces; `podSelector: {}` matches all pods
in the policy namespace unless a namespace selector narrows the namespace set;
`namespaceSelector: {}` spans namespaces. These receive MEDIUM review findings
even though a peer object is present. The scanner does not resolve nonempty
label selectors or combine policies, and a finding is not proof of reachability.
Try the synthetic example from the repository root:

```bash
python3 cloudmesh_sentinel/cli.py examples/kubernetes-broad-selector.json --input-kind kubernetes --fail-on medium
```

It produces one MEDIUM finding and exits 1. This example is for scanning, not
for applying to a cluster.

## Layout

- `base/` contains the reusable application manifests.
- `overlays/dev/` creates a small development variant with one replica; CI
  validates that this lightweight setting is retained.

The base applies a few deliberate security defaults:

- The container runs as an unprivileged user.
- The workload uses a deliberately versioned `nginx-unprivileged` image rather
  than a floating `latest` tag, and validation prevents accidental image drift.
- Pods use the `RuntimeDefault` seccomp profile, which applies the container
  runtime's default system-call filtering.
- The namespace requests the `restricted` Pod Security Standard, so clusters
  with Pod Security Admission enabled reject non-compliant Pods.
- Pods use a dedicated service account, with token mounting disabled because
  this static demo does not need Kubernetes API access.
- Privilege escalation is disabled and Linux capabilities are dropped.
- The root filesystem is read-only; only the NGINX runtime directories are
  mounted as temporary writable volumes.
- The NGINX configuration adds `nosniff`, `DENY` framing, and no-referrer
  response headers for the static demo endpoint.
- A default-deny NetworkPolicy restricts ingress to explicitly selected
  CloudMesh pods and blocks all egress from this static demo application.
- The Service uses `ClusterIP`, keeping the demo reachable only from within the
  cluster unless an explicit exposure method is added later.
- CPU and memory requests/limits are set.
- Ephemeral-storage requests and limits are set, and each writable NGINX
  runtime volume has a size cap to prevent temporary files from exhausting a
  node's local disk.
- A `LimitRange` supplies conservative CPU and memory defaults for any future
  containers in the namespace, while a `ResourceQuota` bounds the small lab to
  five Pods, 500m requested CPU, 512Mi requested memory, and 1 CPU/1Gi memory
  in total limits.
- A startup probe gives the container up to one minute to become available
  before readiness and liveness checks begin, with a two-second timeout for
  each probe attempt.
- Health probes call a dedicated `/healthz` endpoint that returns `ok`, rather
  than treating any successful page response as a health signal. All probes
  time out after two seconds; readiness and liveness mark the container
  unhealthy after three failed checks.
- Rolling updates keep existing Pods available while one replacement Pod starts;
  a replacement must remain healthy for 10 seconds before it is considered
  available, and Kubernetes reports a stalled rollout after two minutes.
- Replicas are spread across nodes when capacity permits, avoiding a single-node
  concentration without preventing a small development cluster from scheduling
  the workload.
- Pods have a 30-second termination grace period so NGINX can finish active
  requests when a rollout or voluntary disruption removes a replica.
- A PodDisruptionBudget requires at least one healthy Pod during voluntary
  disruptions such as a planned node drain.

## Validate without a cluster

If `kubectl` is installed, render the development configuration locally:

```bash
kubectl kustomize kubernetes/overlays/dev
```

This command only renders YAML; it does not create a cluster or deploy
anything.

To render the overlay and verify the key security defaults used in this lab:

```bash
bash scripts/validate-kubernetes.sh
```

For usage information, run `bash scripts/validate-kubernetes.sh --help`
(or `-h`). Help exits 0 without requiring `kubectl` or creating temporary
files. Unsupported arguments exit 2 before rendering, so a typo or an
unsupported overlay name cannot silently run development checks.

The command above uses a path relative to the repository root. From another
folder, pass the script's absolute path to `bash`; the script locates the
development overlay relative to its own location. For example, from this
`kubernetes/` folder, run `bash ../scripts/validate-kubernetes.sh`.

The script ignores shell `CDPATH` settings while resolving its repository
root. This prevents directory-search output from corrupting the overlay path
when the script is invoked using a relative path. A regression test exercises
this case with controlled renderer output and checks the exact overlay argument.

It requires `kubectl` on your
`PATH`; if it is missing, the script exits with a clear prerequisite message
before creating temporary files. You can also use the GitHub Actions
Kubernetes validation job, which sets up `kubectl` for the runner.

Before creating temporary files, validation also checks that `dirname`,
`mktemp`, `rm`, `sed`, and `grep` are available on `PATH`. A missing utility
produces a prerequisite error (exit 1), rather than a misleading policy
failure or a temporary file that cannot be cleaned up. Help remains available
without these tools. These are standard system utilities, not new packages.

The script checks that the rendered manifests retain the NetworkPolicy,
restricted Pod Security enforcement, dedicated service account with token
mounting disabled, non-root and read-only filesystem settings, default-deny
egress behavior, the one-replica development overlay, privilege-escalation and capability restrictions, rollout
stability and availability settings, internal-only service exposure,
`RuntimeDefault` seccomp, health-probe timeouts and failure thresholds, CPU and
memory resource bounds, all writable-volume size caps, the approved container
image, response-security headers, a 30-second termination grace period, and
PodDisruptionBudget. It does not connect to or change a cluster.

Required settings are matched as complete lines after trimming surrounding
whitespace, with an optional YAML list-item marker (`- `). This accepts fields
that Kustomize places first in a list item, such as `- image: ...`, while
still checking the exact value. This prevents values such as `replicas: 10` from satisfying
`replicas: 1`, and prevents a commented NGINX header from passing. The egress
prohibition remains a substring check so inline forms such as `egress: []`
are still rejected.

The forbidden-setting check distinguishes a successful search with no match
from a search-tool error. If that search fails, validation exits 1, preserves
the original error, and reports `could not check forbidden setting` with the
search exit code instead of reporting success. Regression tests inject search
errors and verify failure, no success message, and temporary-file cleanup.

These are text guardrails, not a YAML schema or per-resource policy engine.
The lab's ephemeral-storage request (`128Mi`) and limit (`256Mi`) must both
appear as complete, uncommented settings. Tests verify that deleting,
commenting out, or changing the limit fails even when the request remains.
This preserves the lab's chosen values; it does not associate each value with
a particular container or validate runtime storage enforcement.
They also require the `/healthz` probe path, container port `8080`, and the
`http` port name and reference to remain present. This catches accidental
removal or replacement of those endpoint settings. It does not verify every
individual probe or resolve port references between resources.
All three probe keys (`startupProbe`, `readinessProbe`, and `livenessProbe`)
must be present as uncommented settings. Regression tests remove or comment
each key and require validation to fail, even when shared endpoint settings
remain elsewhere in the output. This is a presence check, not validation of
each probe's complete configuration or behavior on a running cluster.
A matching setting elsewhere in the rendered output can still satisfy a
requirement. Semantic validation will be needed as the lab gains workloads.

The standard Python test suite includes validator regression tests using
controlled renderer output, so it runs without `kubectl` or a cluster:

```bash
python3 -m unittest discover -s tests -p test_kubernetes_validator.py -v
```

Those tests cover matching and failure behavior; the Kubernetes Actions job
separately checks the real Kustomize output.

The validator's exit trap removes its temporary rendered manifest on normal
success and error exits. Regression tests use a dedicated temporary directory
and verify cleanup before the test harness removes that directory, including
renderer errors, empty output, and rejected settings. They also check that an
unrelated fixture file survives. This does not cover forced termination such
as `SIGKILL`, which cannot run an exit trap.

If temporary-file creation fails, validation exits 1 before invoking Kustomize.
The original system error is preserved alongside a message to check temporary
directory permissions and available disk space. Fix the local storage issue
and rerun validation; this is not a manifest policy failure.

If rendering fails, the validator preserves the renderer's error and reports
that the development overlay could not be rendered. A failed renderer cannot
pass even if it emitted valid-looking content first. Empty or whitespace-only
output receives a separate `rendered no content` error before policy checks.
Output consisting only of YAML comments or document markers (`---` and `...`)
is also treated as empty. Comments and markers alongside resource content
are allowed. This distinguishes an empty render from missing security fields;
it is not a full YAML syntax or resource validation step.
These failures exit 1, making CI failures easier to distinguish from a missing
security setting.

## Apply to a local cluster later

When a local Kubernetes cluster is available, apply the development overlay:

```bash
kubectl apply -k kubernetes/overlays/dev
kubectl get all -n cloudmesh-dev
```

## Kubernetes JSON scanning

To review several workloads alongside GCP plans, use the [batch scanner](../docs/batch.md).
Each Kubernetes entry explicitly declares `"kind": "kubernetes"`; reports retain
the source file and container address, with one severity gate across the batch.

Sentinel can inspect workload, Service, NetworkPolicy, and RBAC JSON offline, without
kubectl or a cluster:

```bash
python3 cloudmesh_sentinel/cli.py examples/kubernetes-safe.json --input-kind kubernetes --fail-on medium
python3 cloudmesh_sentinel/cli.py examples/kubernetes-risky.json --input-kind kubernetes --format markdown --fail-on high
python3 cloudmesh_sentinel/cli.py examples/kubernetes-hostport-risky.json --input-kind kubernetes --fail-on high
python3 cloudmesh_sentinel/cli.py examples/kubernetes-networkpolicy-safe.json --input-kind kubernetes --fail-on medium
python3 cloudmesh_sentinel/cli.py examples/kubernetes-rbac-safe.json --input-kind kubernetes --fail-on medium
```

The safe fixture returns zero findings. The risky fixture returns HIGH and
MEDIUM findings and exits 1. These are scanner inputs, not complete deployment
templates; use the existing Kustomize files to deploy the lab.

The hostPort fixture isolates a HIGH finding for a container binding a node
port. This is a configuration review signal, not proof the port is reachable:
host IP selection, firewall rules, admission changes, and runtime networking
are not resolved. Sentinel checks regular, init, and ephemeral containers and
reports at most one hostPort finding per container even if several ports bind.
The `ports` field must be a list of objects when supplied; explicit `hostPort`
must be an integer from 0 through 65535 (not a boolean). Omitted/null/zero
hostPort does not produce this finding. Malformed supplied values cause input
error 2 with no partial report in single or batch scans.

Supported inputs are a single Pod, Deployment, StatefulSet, DaemonSet,
ReplicaSet, Job, CronJob, Service, NetworkPolicy, Role, ClusterRole, RoleBinding,
or ClusterRoleBinding, or a Kubernetes `List` of these resources. Supply
JSON explicitly with `--input-kind kubernetes`; YAML parsing is not included.
Unsupported kinds, empty Lists, Windows workloads, and missing container lists
produce an input error (exit 2), preventing an unsupported file from appearing
to pass. This is not a complete Kubernetes schema validator.

For RBAC Roles and ClusterRoles, the scanner reports one HIGH finding for a
rule with wildcard verbs and resources, or for read permission (`get`, `list`,
`watch`, or `*`) on core API Secrets, including wildcard core resources.
Other wildcard verb or resource rules are MEDIUM. For RoleBindings and
ClusterRoleBindings with subjects, referencing the built-in `cluster-admin`
ClusterRole is HIGH; a RoleBinding grants it only within its namespace, while
a ClusterRoleBinding grants it cluster-wide. The bundled pod-reader Role is a
safe example. Risky examples are constructed in tests, not committed as
deployable manifests. Malformed rule and binding shapes fail with exit 2 and
no partial report. These checks inspect definitions and references only:
they do not resolve other bindings, aggregated ClusterRoles, effective subject
permissions, admission policy, or a live cluster. A Role finding does not
prove the permissions have been granted. See the
[Kubernetes RBAC guide](https://kubernetes.io/docs/reference/access-authn-authz/rbac/).

The scanner also reports HIGH for `escalate`, `bind`, or wildcard verbs on
`roles` or `clusterroles` in the RBAC API group. Kubernetes normally limits
which permissions a user can place in a Role or grant through a Binding;
these verbs can bypass the corresponding checks. The finding remains a review
signal even when `resourceNames` narrows a `bind` grant, since the named Role
may still carry sensitive permissions. It does not assert that the Role has
been bound to a subject or that privilege escalation has occurred.

Identity impersonation is also reviewed. An unrestricted `impersonate` grant
on core API `users`, `groups`, or `serviceaccounts` is HIGH; a grant limited
with `resourceNames` is MEDIUM. For namespaced Roles, only ServiceAccount
impersonation is considered, because user and group impersonation requires a
ClusterRole and ClusterRoleBinding. A binding that names `system:anonymous`
or `system:unauthenticated` is MEDIUM, even if the referenced Role is not in
the input. These are configuration review signals: the scanner does not
resolve effective access, API-server anonymous authentication settings, or
whether a named identity is privileged. See the
[Kubernetes impersonation guide](https://kubernetes.io/docs/reference/access-authn-authz/user-impersonation/)
and [authentication guide](https://kubernetes.io/docs/reference/access-authn-authz/authentication/).

For NetworkPolicies, the scanner checks rules for an empty or missing `from`
(ingress) or `to` (egress) list, which permits any source or destination for
that rule. It also reviews explicit `ipBlock.cidr` values spanning all IPv4
(`0.0.0.0/0`) or IPv6 (`::/0`) addresses, even alongside narrower peers.
`ipBlock.except` ranges can narrow the actual allowed set; the finding is a
review signal, not a claim that every address is reachable. CIDRs and
exclusions are validated, and an exclusion outside its parent CIDR is an input
error. A rule with no `ports` list, or a port entry without `port`, is
HIGH because it covers all port numbers (though `protocol` may still narrow
traffic). A rule limited to specified ports is MEDIUM. An empty
`ingress`/`egress` rule list is not an allow rule,
so the bundled default-deny example has zero findings. Omitted `policyTypes`
defaults to Ingress and also Egress when egress rules exist. Malformed rule,
peer-list, port-list, IP block, top-level selector, or policy-type shapes fail the entire
scan with exit 2. Nested peer selectors and port values are not fully validated.
The scanner does not combine multiple policies, resolve selectors or CIDRs,
check CNI enforcement, or prove actual network reachability. A clean result
does not establish that traffic is restricted. Risky policy inputs are built
in tests, not committed as deployable examples. See the
[Kubernetes NetworkPolicy guide](https://kubernetes.io/docs/concepts/services-networking/network-policies/).

For Services, the scanner separately flags `LoadBalancer`, `NodePort` (or an
explicit nonzero `nodePort`), and nonempty `externalIPs` as HIGH review signals.
For example, a Service with `"type": "LoadBalancer"` and a nonzero `nodePort`
produces two findings. Risky Services are generated inside tests rather than
committed as deployable fixtures. `ClusterIP` and `ExternalName` do not trigger
these checks. A finding means exposure is requested in configuration, not that
the Service is reachable:
cloud load-balancer settings, firewalls, routes, and admission changes are not
resolved. Service `type` must be a supported string when supplied; `ports`
must be a list of objects; `nodePort` must be an integer from 0 to 65535; and
`externalIPs` must be a list of IP address strings. Malformed supplied fields
fail the whole scan with exit 2 and no partial report.

`securityContext.procMount: Unmasked` produces a HIGH finding for
regular, init, and ephemeral containers because it relaxes the default `/proc`
masking. Supplied `procMount` values other than `Default` or `Unmasked` fail
input validation. The scanner does not verify cluster admission policy.

Container capability `add` and `drop` fields must be lists of strings when
non-null. For example, `"drop": ["ALL"]` is accepted, but `"drop": "ALL"`
returns input error 2 without a report. Missing/null/empty drop lists still
produce the missing-ALL finding; `["NOT_ALL"]` does not satisfy it. These
checks apply to regular, init, and ephemeral containers.

Explicit non-null `runAsUser` values at pod or container level must be
non-negative integers. Strings such as `"0"`, booleans, fractions, negative
values, arrays, and objects produce input error 2. Numeric `0` remains a HIGH
root-user finding. A non-null container UID overrides the pod UID; `null`
inherits the pod UID. All explicit values are type-checked even when overridden.
This does not inspect image users.

`runAsGroup: 0` produces a MEDIUM finding for affected containers,
including inherited pod values and init or ephemeral containers. A container's
nonzero group overrides the pod group, while `null` inherits it. Malformed
explicit group IDs fail input validation. Missing group IDs are not flagged:
this rule does not resolve image
defaults, implicit group membership, or file permissions. See the
[Kubernetes security-context guide](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/).

Pod `securityContext.supplementalGroups` must be a list of non-negative integer
group IDs when supplied. An explicit `0` produces one MEDIUM pod finding because
root-group membership can affect access to group-owned files. Missing or empty
lists are not flagged. This does not resolve image-defined implicit groups,
volume permissions, or actual runtime identity.

Pod `securityContext.fsGroup` must be a non-negative integer when supplied.
Explicit `fsGroup: 0` produces one MEDIUM pod finding because it can grant
root-group access to mounted volume files. Missing or null values are not
inferred. The scanner does not inspect actual volume ownership or permissions.

HIGH findings cover host network/PID/IPC access, hostPath volumes, hostPort
bindings, privileged containers, privilege escalation not explicitly disabled,
missing/false runAsNonRoot, explicit root UID 0, and added `SYS_ADMIN`.
MEDIUM findings cover token mounting not explicitly disabled in the pod,
writable container roots, missing ALL capability drop, other added
capabilities, explicit root primary/supplemental GID or fsGroup 0, and
missing/unconfined seccomp profiles.

Adding `SYS_ADMIN` is a HIGH finding, not the ordinary MEDIUM added-capability
finding. This broad Linux capability can enable system administration actions;
the scanner reports one finding per affected container (including init and
ephemeral containers). Other added capabilities retain the MEDIUM review signal.
This is not a complete implementation of Kubernetes Pod Security Standards.

Pod and container `securityContext` values must be JSON objects when non-null.
Arrays (including empty arrays), booleans, numbers, and strings cause input
error 2 with no partial report. This applies to regular, init, and ephemeral
containers, and pod contexts are validated even when containers override them.
Omitted/null contexts are treated as absent, retaining existing baseline
warnings; an empty object remains valid input, not a guarantee of safety.

Container `securityContext.capabilities` must also be an object when non-null.
Arrays, strings, numbers, and booleans cause input error 2 with no partial
report, including in init and ephemeral containers. Missing/null values and
empty objects retain the existing missing-`ALL` warning. The `add` and `drop`
fields still require lists of strings; this does not validate capability names.

`shareProcessNamespace: true` produces a MEDIUM pod finding because containers
can inspect processes in their sibling containers. It does not imply host
process access; `hostPID` is checked separately as HIGH.

Security flags must be JSON booleans when non-null: pod `hostNetwork`, `hostPID`,
`hostIPC`, `shareProcessNamespace`, `automountServiceAccountToken`;
pod/container `runAsNonRoot`; and
container `privileged`, `allowPrivilegeEscalation`, `readOnlyRootFilesystem`.
Strings (including `"true"`/`"false"`), numbers, arrays, and objects cause input
error 2 with no report. All container groups are checked, and invalid pod values
are rejected even when overridden. Missing/null values retain the existing
baseline findings; this is not a complete Kubernetes schema validator.

Regular, init, and ephemeral containers are checked individually. Non-null
container runAsNonRoot, runAsUser, runAsGroup, and seccomp settings override
pod-level values; missing or null values inherit the pod setting. An
unsafe sidecar cannot be hidden by a safe container. Each finding names the
kind, namespace, workload, container group, and container where applicable.

This is CloudMesh's conservative Linux baseline, not a complete Pod Security
Standards implementation. Token findings do not resolve ServiceAccount defaults;
Localhost seccomp profiles are accepted without checking node files. Admission
mutation, actual image users, networking reachability, effective RBAC, and runtime behavior
are not evaluated. Existing text-based Kustomize validation remains separate.
The JSON scanner does not automatically scan the YAML lab manifests.

The shared JSON parser rejects overflowing decimal/exponent values such as
`1e999` anywhere in the input with exit code 2 and no partial report, including
batch scans. Finite numbers retain normal Python float precision.

Non-null `seccompProfile` values must be objects, with a string `type` when
non-null. Malformed pod profiles are rejected even if containers override them;
regular, init, and ephemeral container profiles are also validated. Invalid
shapes cause input error 2 with no partial report. Missing/null/empty profiles
and missing/null/unrecognized type names retain the existing MEDIUM finding
when selected as the effective profile. This validates input shape, not the
profile's contents or availability on a node.

GitHub Actions checks safe/risky JSON gates. The container job checks the same
examples inside the image. Regression tests cover unsafe sidecars, inherited
settings and overrides, init/ephemeral containers, host access, supported kinds,
invalid input, and text/JSON/Markdown output.

References: [Kubernetes application security checklist](https://kubernetes.io/docs/concepts/security/application-security-checklist/)
and [security contexts](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/).

To remove the local lab again:

```bash
kubectl delete -k kubernetes/overlays/dev
```

### Local seccomp profile validation

When `seccompProfile.type` is `Localhost`, the JSON scanner requires a nonempty
`localhostProfile` naming a relative path, such as `profiles/allow.json`. Missing
paths, invalid value types, absolute paths, parent traversal (`..` components),
and NUL characters are rejected. Other profile types cannot specify a non-null
`localhostProfile`. This applies to pod, regular, init, and ephemeral container
contexts, including pod settings inherited by containers.

Invalid input exits with code 2 and no partial report in single-file and batch
scans. The offline scanner validates the path only; it cannot confirm that the
profile exists on a cluster node or inspect its syscall restrictions. See the
[Kubernetes seccomp documentation](https://kubernetes.io/docs/reference/node/seccomp/).
