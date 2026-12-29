import argparse
import hashlib
import json
import math
import sys
import unicodedata
from ipaddress import collapse_addresses, ip_address, ip_network
from pathlib import Path
from urllib.parse import quote

PUBLIC_MEMBERS = {"allUsers", "allAuthenticatedUsers"}
SENSITIVE_TCP_PORTS = {22, 3389, 2375, 5432, 3306, 6379, 27017, 9200, 6443}
PRIVILEGED_PROJECT_ROLES = {"roles/owner", "roles/editor"}
SEVERITY_RANK = {"MEDIUM": 1, "HIGH": 2}

# Only fields where an unknown apply-time value can change a security decision.
UNKNOWN_SECURITY_FIELDS = {
    "google_compute_firewall": (("source_ranges",), ("allow",), ("disabled",)),
    "google_compute_instance": (("network_interface", "*", "access_config"),
                                ("network_interface", "*", "ipv6_access_config")),
    "google_storage_bucket": (("uniform_bucket_level_access",),
                              ("public_access_prevention",), ("soft_delete_policy",)),
    "google_sql_database_instance": (("settings", "*", "ip_configuration", "*", "ipv4_enabled"),
                                     ("settings", "*", "ip_configuration", "*", "authorized_networks"),
                                     ("settings", "*", "backup_configuration"),
                                     ("settings", "*", "deletion_protection_enabled")),
    "google_container_cluster": (("master_authorized_networks_config",),),
}


def unknown_security_paths(resource_type, after_unknown):
    """Summarize known security-relevant unknown paths without exposing values."""
    if after_unknown is None:
        return []
    if not isinstance(after_unknown, dict):
        raise ValueError("Resource change.after_unknown must be an object or null")

    def marked(node, path, prefix=()):
        if node is True:
            return {".".join(prefix or path)}
        if node is False or node is None or not path:
            return set()
        segment, *remaining = path
        if segment == "*":
            if not isinstance(node, list):
                raise ValueError("Resource change.after_unknown nested list is malformed")
            result = set()
            for item in node:
                result.update(marked(item, remaining, prefix))
            return result
        if not isinstance(node, dict):
            raise ValueError("Resource change.after_unknown nested object is malformed")
        if segment not in node:
            return set()
        return marked(node[segment], remaining, (*prefix, segment))

    paths = set()
    for path in UNKNOWN_SECURITY_FIELDS.get(resource_type, ()):
        paths.update(marked(after_unknown, path))
    return sorted(paths)


def terminal_text(value):
    """Render untrusted text without terminal controls or direction overrides."""
    return "".join(character.encode("unicode_escape").decode("ascii")
                   if unicodedata.category(character) in {"Cc", "Cf", "Cs", "Zl", "Zp"}
                   else character for character in str(value))


def public_firewall_findings(after: dict, address: str) -> list[tuple[str, str, str]]:
    """Inspect explicit public ingress ranges; unknown sources are not inferred."""
    validate_boolean_fields(after, ["disabled"])
    rules = after.get("allow")
    if rules is None:
        rules = []
    if not isinstance(rules, list) or not all(isinstance(rule, dict) for rule in rules):
        raise ValueError("Firewall allow must be a list of objects")
    if after.get("disabled") is True or after.get("direction") == "EGRESS" or not rules:
        return []
    public_ranges = set()
    source_networks = {4: [], 6: []}
    sources = after.get("source_ranges")
    if sources is not None and (not isinstance(sources, list)
                                or not all(isinstance(source, str) for source in sources)):
        raise ValueError("Firewall source_ranges must be a list of strings")
    for source in sources or []:
        try:
            network = ip_network(source, strict=False)
        except ValueError as error:
            raise ValueError("Firewall source_ranges contains an invalid IP network") from error
        source_networks[network.version].append(network)
        if network.prefixlen == 0:
            public_ranges.add(str(network))
    for version, networks in source_networks.items():
        if any(network.prefixlen == 0 for network in collapse_addresses(networks)):
            public_ranges.add("0.0.0.0/0" if version == 4 else "::/0")

    allows_admin = False
    for rule in rules:
        ports = rule.get("ports")
        if ports is not None and (not isinstance(ports, list)
                                  or not all(isinstance(port, str) for port in ports)):
            raise ValueError("Firewall allow.ports must be a list of strings")
        # Older synthetic examples omit protocol; preserve their TCP behavior.
        protocol = rule.get("protocol", "tcp")
        if not isinstance(protocol, str) or not protocol.strip():
            raise ValueError("Firewall allow.protocol must be a nonempty string")
        protocol = protocol.lower()
        if protocol == "all":
            allows_admin = True
        elif protocol in {"tcp", "6"}:
            ports = ports or []
            if not ports:
                allows_admin = True
            for value in ports:
                bounds = value.split("-")
                if (len(bounds) not in {1, 2} or not all(part.isascii() and part.isdecimal() for part in bounds)
                        or any(len(part) > 5 for part in bounds)):
                    raise ValueError("Firewall allow.ports contains an invalid TCP port or range")
                start, end = int(bounds[0]), int(bounds[-1])
                if not (1 <= start <= end <= 65535):
                    raise ValueError("Firewall allow.ports contains an invalid TCP port or range")
                if any(start <= port <= end for port in SENSITIVE_TCP_PORTS):
                    allows_admin = True
    severity = "HIGH" if allows_admin else "MEDIUM"
    return [(severity, address, f"Firewall allows traffic from {source}.")
            for source in sorted(public_ranges)]


def object_list(value, field):
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise ValueError(f"{field} must be a list of objects")
    return value


def sql_allows_all_ipv4(configuration):
    networks = []
    for entry in object_list(configuration.get("authorized_networks"), "Cloud SQL authorized_networks"):
        value = entry.get("value")
        if value is None:
            continue
        try:
            if not isinstance(value, str):
                raise ValueError
            network = ip_network(value, strict=False)
        except ValueError as error:
            raise ValueError("Cloud SQL authorized_networks.value must be an IP address or CIDR") from error
        if network.version == 4:
            networks.append(network)
    return any(network.prefixlen == 0 for network in collapse_addresses(networks))


def iam_members(after):
    member = after.get("member")
    members = after.get("members")
    if member is not None and not isinstance(member, str):
        raise ValueError("IAM member must be a string")
    if members is not None and (not isinstance(members, list)
                                or not all(isinstance(value, str) for value in members)):
        raise ValueError("IAM members must be a list of strings")
    return set(members or []) | ({member} if member is not None else set())


def scan_plan(plan: dict) -> list[tuple[str, str, str]]:
    if not isinstance(plan, dict):
        raise ValueError("Expected a Terraform plan object")
    changes = plan.get("resource_changes", [])
    if not isinstance(changes, list):
        raise ValueError("Expected a plan object with a resource_changes list")
    findings = []

    for resource in changes:
        if not isinstance(resource, dict):
            raise ValueError("Each resource_changes entry must be an object")
        address = resource.get("address", "unknown resource")
        if not isinstance(address, str) or not address.strip():
            raise ValueError("Resource address must be a nonempty string")
        resource_type = resource.get("type", "")
        if not isinstance(resource_type, str):
            raise ValueError("Resource type must be a string")
        change = resource.get("change", {})
        if not isinstance(change, dict):
            raise ValueError("Resource change must be an object")
        actions = change.get("actions", [])
        if not isinstance(actions, list) or not all(isinstance(action, str) for action in actions):
            raise ValueError("Resource change.actions must be a list of strings")
        after = change.get("after")
        if after is None:
            after = {}
        elif not isinstance(after, dict):
            raise ValueError("Resource change.after must be an object or null")
        unknown_paths = unknown_security_paths(resource_type, change.get("after_unknown"))
        if unknown_paths:
            findings.append(("MEDIUM", address,
                             "Security-relevant planned values are unknown until apply: " +
                             ", ".join(unknown_paths) + "; review before deployment."))

        if resource_type == "google_service_account_key" and "create" in actions:
            findings.append(("HIGH", address, "Service account key will be created; review long-lived credential usage."))

        if resource_type in {"google_project_iam_policy", "google_storage_bucket_iam_policy"}:
            policy_data = after.get("policy_data")
            if policy_data is not None:
                policy = json.loads(policy_data, object_pairs_hook=reject_duplicate_keys,
                                    parse_constant=reject_nonfinite_constant,
                                    parse_float=parse_finite_float)
                if not isinstance(policy, dict) or not isinstance(policy.get("bindings", []), list):
                    raise ValueError("Expected IAM policy object with bindings list")
                public = privileged = False
                for binding in policy.get("bindings", []):
                    if not isinstance(binding, dict) or not isinstance(binding.get("members", []), list):
                        raise ValueError("Expected IAM binding object with members list")
                    members = binding.get("members", [])
                    if not all(isinstance(member, str) for member in members):
                        raise ValueError("Expected IAM members to be strings")
                    public |= bool(PUBLIC_MEMBERS.intersection(members))
                    privileged |= (binding.get("role") in PRIVILEGED_PROJECT_ROLES and
                                   any(member.startswith("serviceAccount:") for member in members))
                if public:
                    findings.append(("HIGH", address, "IAM policy includes a public principal."))
                if privileged and resource_type == "google_project_iam_policy":
                    findings.append(("HIGH", address, "Service account receives a privileged project IAM role."))

        if actions == ["delete"]:
            findings.append(("HIGH", address, "Resource will be deleted."))

        if "delete" in actions and "create" in actions:
            findings.append(("HIGH", address, "Resource will be replaced."))

        if resource_type == "google_compute_firewall":
            findings.extend(public_firewall_findings(after, address))

        if resource_type == "google_compute_instance":
            has_public_ip = False
            for interface in object_list(after.get("network_interface"), "Compute network_interface"):
                for field in ("access_config", "ipv6_access_config"):
                    configurations = object_list(interface.get(field), "Compute " + field)
                    if configurations:
                        has_public_ip = True
            if has_public_ip:
                findings.append(
                    ("HIGH", address, "Compute instance has a public IP address.")
                )

        if resource_type.startswith("google_storage_bucket_iam_"):
            members = iam_members(after)
            if PUBLIC_MEMBERS.intersection(members):
                findings.append(
                    ("HIGH", address, "Cloud Storage access is public.")
                )

        acl_list_types = {"google_storage_bucket_acl", "google_storage_object_acl",
                          "google_storage_default_object_acl"}
        acl_entry_types = {"google_storage_bucket_access_control",
                           "google_storage_object_access_control",
                           "google_storage_default_object_access_control"}
        if resource_type in acl_list_types | acl_entry_types:
            role_entities = after.get("role_entity")
            if role_entities is not None and (not isinstance(role_entities, list) or
                                              not all(isinstance(item, str) and ":" in item
                                                      for item in role_entities)):
                raise ValueError("Cloud Storage ACL role_entity must be a list of ROLE:entity strings")
            entity = after.get("entity")
            if entity is not None and not isinstance(entity, str):
                raise ValueError("Cloud Storage ACL entity must be a string")
            predefined = after.get("predefined_acl")
            if predefined is not None and not isinstance(predefined, str):
                raise ValueError("Cloud Storage predefined_acl must be a string")
            default_acl = after.get("default_acl")
            if default_acl is not None and not isinstance(default_acl, str):
                raise ValueError("Cloud Storage default_acl must be a string")
            public_entities = set()
            for role_entity in role_entities or []:
                public_entities.add(role_entity.split(":", 1)[1])
            if entity is not None:
                public_entities.add(entity)
            public_predefined = any(value in {"publicRead", "publicReadWrite", "authenticatedRead"}
                                    for value in (predefined, default_acl))
            if PUBLIC_MEMBERS.intersection(public_entities) or public_predefined:
                findings.append(("HIGH", address,
                                 "Cloud Storage ACL grants public or all-authenticated-user access; review effective bucket policy."))

        if resource_type in {
            "google_project_iam_member",
            "google_project_iam_binding",
        }:
            members = iam_members(after)
            role = after.get("role")
            if PUBLIC_MEMBERS.intersection(members):
                findings.append(
                    ("HIGH", address, "Project IAM change includes a public principal.")
                )
            has_service_account = any(
                isinstance(member, str) and member.startswith("serviceAccount:")
                for member in members
            )

            if role in PRIVILEGED_PROJECT_ROLES and has_service_account:
                findings.append(
                    (
                        "HIGH",
                        address,
                        "Service account receives a privileged project IAM role.",
                    )
                )

        if resource_type == "google_storage_bucket":
            validate_boolean_fields(after, ["uniform_bucket_level_access"])
            if after.get("uniform_bucket_level_access") is False:
                findings.append(
                    (
                        "MEDIUM",
                        address,
                        "Cloud Storage bucket does not use uniform bucket-level access.",
                    )
                )
            prevention = after.get("public_access_prevention")
            if prevention is not None:
                if prevention not in ("enforced", "inherited"):
                    raise ValueError("Cloud Storage public_access_prevention must be enforced or inherited")
                before = change.get("before")
                if prevention == "inherited" and isinstance(before, dict) and before.get("public_access_prevention") == "enforced":
                    findings.append(("MEDIUM", address,
                                     "Cloud Storage public access prevention changes from enforced to inherited; verify organization policy."))
            policies = object_list(after.get("soft_delete_policy"), "Cloud Storage soft_delete_policy")
            if len(policies) > 1:
                raise ValueError("Cloud Storage soft_delete_policy must contain at most one block")
            for policy in policies:
                duration = policy.get("retention_duration_seconds")
                if duration is not None:
                    if type(duration) is not int or duration < 0:
                        raise ValueError("Cloud Storage soft_delete_policy.retention_duration_seconds must be a non-negative integer")
                    if duration == 0:
                        findings.append(("MEDIUM", address,
                                         "Cloud Storage soft delete is disabled; review recovery requirements."))

        if resource_type == "google_sql_database_instance":
            settings = object_list(after.get("settings"), "Cloud SQL settings")
            public_ipv4 = False
            unrestricted_ipv4 = False
            for setting in settings:
                validate_boolean_fields(setting, ["deletion_protection_enabled"])
                for backup in object_list(setting.get("backup_configuration"), "Cloud SQL backup_configuration"):
                    validate_boolean_fields(backup, ["enabled"])
                for configuration in object_list(setting.get("ip_configuration"), "Cloud SQL ip_configuration"):
                    validate_boolean_fields(configuration, ["ipv4_enabled"])
                    if sql_allows_all_ipv4(configuration):
                        unrestricted_ipv4 = True
                    if configuration.get("ipv4_enabled") is True:
                        public_ipv4 = True
            if any(
                backup.get("enabled") is False
                for setting in settings
                for backup in setting.get("backup_configuration") or []
            ):
                findings.append(
                    ("MEDIUM", address, "Cloud SQL automated backups are explicitly disabled; review recovery coverage.")
                )
            if any(setting.get("deletion_protection_enabled") is False for setting in settings):
                findings.append(("MEDIUM", address,
                                 "Cloud SQL instance deletion protection is explicitly disabled; review deletion risk."))
            if public_ipv4:
                findings.append(
                    ("HIGH", address, "Cloud SQL instance permits a public IPv4 address.")
                )
            if unrestricted_ipv4:
                findings.append(("HIGH", address, "Cloud SQL authorized networks cover every IPv4 address."))

        if resource_type == "google_container_cluster":
            allows_anywhere = False
            for configuration in object_list(after.get("master_authorized_networks_config"),
                                             "GKE master_authorized_networks_config"):
                networks = []
                for cidr in object_list(configuration.get("cidr_blocks"), "GKE cidr_blocks"):
                    value = cidr.get("cidr_block")
                    if value is None:
                        continue
                    try:
                        if not isinstance(value, str):
                            raise ValueError
                        network = ip_network(value, strict=False)
                    except ValueError as error:
                        raise ValueError("GKE cidr_block must be an IP address or CIDR") from error
                    if network.version == 4:
                        networks.append(network)
                if any(network.prefixlen == 0 for network in collapse_addresses(networks)):
                    allows_anywhere = True
            if allows_anywhere:
                findings.append(
                    (
                        "HIGH",
                        address,
                        "GKE control plane allows access from 0.0.0.0/0.",
                    )
                )

    return findings


def security_context(resource):
    context = resource.get("securityContext")
    if context is None:
        return {}
    if not isinstance(context, dict):
        raise ValueError("securityContext must be an object")
    return context


def validate_seccomp_profile(context):
    profile = context.get("seccompProfile")
    if profile is None:
        return
    if not isinstance(profile, dict):
        raise ValueError("seccompProfile must be an object")
    profile_type = profile.get("type")
    if profile_type is not None and not isinstance(profile_type, str):
        raise ValueError("seccompProfile.type must be a string")
    local_path = profile.get("localhostProfile")
    if profile_type == "Localhost":
        if (not isinstance(local_path, str) or not local_path.strip()
                or local_path.startswith("/") or ".." in local_path.split("/")
                or "\x00" in local_path or not any(part not in ("", ".") for part in local_path.split("/"))):
            raise ValueError("seccompProfile.localhostProfile must name a relative profile path without parent traversal")
    elif local_path is not None:
        raise ValueError("seccompProfile.localhostProfile requires type Localhost")


def validate_boolean_fields(context, fields):
    for field in fields:
        value = context.get(field)
        if value is not None and not isinstance(value, bool):
            raise ValueError(f"{field} must be a boolean")


def validate_user_id(context):
    for field in ("runAsUser", "runAsGroup"):
        value = context.get(field)
        if value is not None and (type(value) is not int or value < 0):
            raise ValueError(f"{field} must be a non-negative integer")


def scan_kubernetes_rbac(resource, address):
    """Review explicit RBAC permissions without resolving effective access."""
    findings = []
    kind = resource["kind"]
    if kind in {"Role", "ClusterRole"}:
        rules = object_list(resource.get("rules"), "RBAC rules")
        for index, rule in enumerate(rules, 1):
            for field in ("apiGroups", "resources", "resourceNames", "nonResourceURLs"):
                value = rule.get(field)
                if value is not None and (not isinstance(value, list)
                                          or not all(isinstance(item, str) for item in value)):
                    raise ValueError(f"RBAC {field} must be a list of strings")
            verbs = rule.get("verbs")
            if not isinstance(verbs, list) or not verbs or not all(isinstance(verb, str) for verb in verbs):
                raise ValueError("RBAC verbs must be a nonempty list of strings")
            resources = rule.get("resources") or []
            urls = rule.get("nonResourceURLs") or []
            if any(not url.startswith("/") and url != "*" or
                   ("*" in url and not url.endswith("*")) or url.count("*") > 1
                   for url in urls):
                raise ValueError("RBAC nonResourceURLs must be absolute paths with an optional suffix wildcard")
            if kind == "ClusterRole" and urls and any(verb in {"get", "post", "put", "patch", "delete", "*"}
                                                       for verb in verbs):
                if any(url in {"*", "/*"} for url in urls):
                    findings.append(("HIGH", address, f"RBAC rule {index} grants access to all non-resource URLs; review API endpoint scope."))
                elif any(url.endswith("*") for url in urls):
                    findings.append(("MEDIUM", address, f"RBAC rule {index} grants a non-resource URL prefix wildcard; review API endpoint scope."))
            wildcard_verbs = "*" in verbs
            wildcard_resources = "*" in resources
            api_groups = rule.get("apiGroups") or []
            rbac_group = any(group in {"rbac.authorization.k8s.io", "*"} for group in api_groups)
            escalation_resources = {"roles", "clusterroles"}
            allows_escalate = (rbac_group and ("escalate" in verbs or wildcard_verbs)
                               and (wildcard_resources or bool(escalation_resources.intersection(resources))))
            allows_bind = (rbac_group and ("bind" in verbs or wildcard_verbs)
                           and (wildcard_resources or bool(escalation_resources.intersection(resources))))
            core_group = any(group in {"", "*"} for group in api_groups)
            identity_resources = {"users", "groups", "serviceaccounts"}
            if kind == "Role":
                identity_resources = {"serviceaccounts"}
            allows_impersonation = (core_group and ("impersonate" in verbs or wildcard_verbs)
                                    and (wildcard_resources or bool(identity_resources.intersection(resources))))
            reads_secrets = (any(group in {"", "*"} for group in api_groups)
                             and ("secrets" in resources or wildcard_resources)
                             and any(verb in {"get", "list", "watch", "*"} for verb in verbs))
            if wildcard_verbs and wildcard_resources:
                findings.append(("HIGH", address, f"RBAC rule {index} grants wildcard verbs and resources."))
            elif allows_escalate or allows_bind:
                verbs_list = ", ".join(verb for verb, allowed in (("escalate", allows_escalate), ("bind", allows_bind))
                                       if allowed)
                findings.append(("HIGH", address, f"RBAC rule {index} grants {verbs_list} on Roles or ClusterRoles; review privilege delegation."))
            elif reads_secrets:
                findings.append(("HIGH", address, f"RBAC rule {index} permits reading Secrets; review sensitive data access."))
            elif allows_impersonation:
                named = bool(rule.get("resourceNames"))
                severity = "MEDIUM" if named else "HIGH"
                scope = "named identities" if named else "identities without resourceNames restriction"
                findings.append((severity, address,
                                 f"RBAC rule {index} permits impersonating {scope}; review delegated identity access."))
            elif wildcard_verbs or wildcard_resources:
                scope = "verbs" if wildcard_verbs else "resources"
                findings.append(("MEDIUM", address, f"RBAC rule {index} grants wildcard {scope}; review scope."))
    else:
        role_ref = resource.get("roleRef")
        if not isinstance(role_ref, dict) or role_ref.get("kind") not in ("Role", "ClusterRole"):
            raise ValueError("RBAC roleRef must name a Role or ClusterRole")
        if role_ref.get("apiGroup") != "rbac.authorization.k8s.io":
            raise ValueError("RBAC roleRef.apiGroup must be rbac.authorization.k8s.io")
        role_name = role_ref.get("name")
        if not isinstance(role_name, str) or not role_name:
            raise ValueError("RBAC roleRef.name must be a nonempty string")
        if kind == "ClusterRoleBinding" and role_ref["kind"] != "ClusterRole":
            raise ValueError("ClusterRoleBinding must reference a ClusterRole")
        subjects = object_list(resource.get("subjects"), "RBAC subjects")
        for subject in subjects:
            if (subject.get("kind") not in ("User", "Group", "ServiceAccount")
                    or not isinstance(subject.get("name"), str) or not subject["name"]):
                raise ValueError("RBAC subjects require a kind and nonempty name")
        if subjects and role_ref["kind"] == "ClusterRole" and role_name == "cluster-admin":
            scope = "cluster-wide" if kind == "ClusterRoleBinding" else "within the binding namespace"
            findings.append(("HIGH", address, f"RBAC binding grants cluster-admin {scope}; review subjects."))
        if any((subject["kind"] == "User" and subject["name"] == "system:anonymous")
               or (subject["kind"] == "Group" and subject["name"] == "system:unauthenticated")
               for subject in subjects):
            findings.append(("MEDIUM", address,
                             "RBAC binding includes an anonymous principal; review unauthenticated access."))
    return findings


def validate_label_selector(selector, field):
    """Reject malformed selectors that could make a risky peer look narrow."""
    if not isinstance(selector, dict) or set(selector) - {"matchLabels", "matchExpressions"}:
        raise ValueError(f"{field} must be a label selector object")
    labels = selector.get("matchLabels", {})
    if not isinstance(labels, dict) or any(not isinstance(key, str) or not key or
                                           not isinstance(value, str) for key, value in labels.items()):
        raise ValueError(f"{field}.matchLabels must map nonempty keys to strings")
    expressions = selector.get("matchExpressions", [])
    if not isinstance(expressions, list):
        raise ValueError(f"{field}.matchExpressions must be a list")
    for expression in expressions:
        if not isinstance(expression, dict) or set(expression) - {"key", "operator", "values"}:
            raise ValueError(f"{field}.matchExpressions entries must be objects")
        operator = expression.get("operator")
        values = expression.get("values", [])
        if (not isinstance(expression.get("key"), str) or not expression["key"] or
                not isinstance(operator, str) or operator not in {"In", "NotIn", "Exists", "DoesNotExist"} or
                not isinstance(values, list) or not all(isinstance(item, str) for item in values) or
                (operator in {"In", "NotIn"} and not values) or
                (operator in {"Exists", "DoesNotExist"} and values)):
            raise ValueError(f"{field}.matchExpressions has invalid key, operator, or values")


def scan_kubernetes(document, check_resource_budgets=False):
    """Inspect Linux workloads, Services, NetworkPolicies, and RBAC offline."""
    findings = []
    supported = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "ReplicaSet",
                 "Service", "NetworkPolicy", "Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"}

    def inspect(resource):
        if not isinstance(resource, dict):
            raise ValueError("Expected Kubernetes resource object")
        kind = resource.get("kind")
        if kind == "List":
            items = resource.get("items")
            if not isinstance(items, list) or not items:
                raise ValueError("Kubernetes List must contain resources")
            for item in items:
                inspect(item)
            return
        if kind not in supported:
            raise ValueError("Unsupported Kubernetes kind; supply a supported workload, Service, NetworkPolicy, or RBAC resource")
        metadata = resource.get("metadata") or {}
        if not isinstance(metadata, dict):
            raise ValueError("Kubernetes metadata must be an object")
        name = metadata.get("name")
        if not isinstance(name, str) or not name:
            raise ValueError("Kubernetes resource requires metadata.name")
        address = f"{kind}/{metadata.get('namespace', 'default')}/{name}"
        if kind in {"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"}:
            if kind in {"ClusterRole", "ClusterRoleBinding"}:
                address = f"{kind}/cluster/{name}"
            findings.extend(scan_kubernetes_rbac(resource, address))
            return
        spec = resource.get("spec")
        if kind == "NetworkPolicy":
            if not isinstance(spec, dict):
                raise ValueError("NetworkPolicy spec must be an object")
            selector = spec.get("podSelector")
            if selector is not None:
                validate_label_selector(selector, "NetworkPolicy podSelector")
            policy_types = spec.get("policyTypes")
            if policy_types is not None and (not isinstance(policy_types, list) or not policy_types
                                             or any(not isinstance(value, str)
                                                    or value not in ("Ingress", "Egress") for value in policy_types)
                                             or len(set(policy_types)) != len(policy_types)):
                raise ValueError("NetworkPolicy policyTypes must contain unique Ingress/Egress values")
            rules_by_direction = {}
            for direction in ("Ingress", "Egress"):
                rules = spec.get(direction.lower())
                if rules is not None and (not isinstance(rules, list)
                                          or not all(isinstance(rule, dict) for rule in rules)):
                    raise ValueError(f"NetworkPolicy {direction.lower()} must be a list of objects")
                rules_by_direction[direction] = rules or []
            effective_types = policy_types or (["Ingress", "Egress"] if rules_by_direction["Egress"] else ["Ingress"])
            for direction in ("Ingress", "Egress"):
                peer_field = "from" if direction == "Ingress" else "to"
                for index, rule in enumerate(rules_by_direction[direction], 1):
                    peers = rule.get(peer_field)
                    ports = rule.get("ports")
                    if peers is not None and (not isinstance(peers, list)
                                              or not all(isinstance(peer, dict) for peer in peers)):
                        raise ValueError(f"NetworkPolicy {peer_field} must be a list of objects")
                    if ports is not None and (not isinstance(ports, list)
                                              or not all(isinstance(port, dict) for port in ports)):
                        raise ValueError("NetworkPolicy ports must be a list of objects")
                    public_blocks = []
                    broad_selectors = []
                    for peer in peers or []:
                        # Empty selectors are valid Kubernetes syntax, but can
                        # match every pod in one or all namespaces. Do not
                        # treat an explicit peer object as automatically narrow.
                        pod_selector = peer.get("podSelector")
                        namespace_selector = peer.get("namespaceSelector")
                        for selector_name, selector_value in (("podSelector", pod_selector),
                                                              ("namespaceSelector", namespace_selector)):
                            if selector_value is not None:
                                validate_label_selector(selector_value, f"NetworkPolicy {selector_name}")
                        if not peer:
                            broad_selectors.append("all pods in all namespaces")
                        elif namespace_selector == {}:
                            broad_selectors.append("all namespaces" if pod_selector is None or pod_selector == {}
                                                   else "all namespaces matching a pod selector")
                        elif pod_selector == {}:
                            broad_selectors.append("all pods in selected namespaces" if namespace_selector is not None
                                                   else "all pods in the policy namespace")
                        block = peer.get("ipBlock")
                        if block is None:
                            continue
                        if not isinstance(block, dict) or not isinstance(block.get("cidr"), str):
                            raise ValueError("NetworkPolicy ipBlock.cidr must be an IP CIDR")
                        try:
                            network = ip_network(block["cidr"], strict=False)
                        except ValueError as error:
                            raise ValueError("NetworkPolicy ipBlock.cidr must be an IP CIDR") from error
                        exclusions = block.get("except", [])
                        if not isinstance(exclusions, list) or not all(isinstance(value, str) for value in exclusions):
                            raise ValueError("NetworkPolicy ipBlock.except must be a list of IP CIDRs")
                        for value in exclusions:
                            try:
                                excluded = ip_network(value, strict=False)
                            except ValueError as error:
                                raise ValueError("NetworkPolicy ipBlock.except must contain IP CIDRs") from error
                            if not excluded.subnet_of(network):
                                raise ValueError("NetworkPolicy ipBlock.except must be within its CIDR")
                        if network.prefixlen == 0:
                            public_blocks.append(str(network))
                    if direction in effective_types and not peers:
                        all_ports = not ports or any(port.get("port") is None for port in ports)
                        severity = "HIGH" if all_ports else "MEDIUM"
                        scope = "all port numbers" if all_ports else "specified ports"
                        findings.append((severity, address,
                                         f"NetworkPolicy {direction.lower()} rule {index} allows any {peer_field} on {scope}; review traffic scope."))
                    elif direction in effective_types and public_blocks:
                        all_ports = not ports or any(port.get("port") is None for port in ports)
                        severity = "HIGH" if all_ports else "MEDIUM"
                        scope = "all port numbers" if all_ports else "specified ports"
                        for block in sorted(set(public_blocks)):
                            findings.append((severity, address,
                                             f"NetworkPolicy {direction.lower()} rule {index} specifies {peer_field} IP block {block} on {scope}; review traffic scope and exclusions."))
                    if direction in effective_types:
                        for scope in sorted(set(broad_selectors)):
                            findings.append(("MEDIUM", address,
                                             f"NetworkPolicy {direction.lower()} rule {index} uses an empty selector for {scope}; review peer scope."))
            return
        if kind == "Service":
            if not isinstance(spec, dict):
                raise ValueError("Service spec must be an object")
            service_type = spec.get("type", "ClusterIP")
            if not isinstance(service_type, str) or service_type not in {"ClusterIP", "NodePort", "LoadBalancer", "ExternalName"}:
                raise ValueError("Service type is invalid")
            external_ips = spec.get("externalIPs")
            if external_ips is not None:
                if not isinstance(external_ips, list) or not all(isinstance(value, str) for value in external_ips):
                    raise ValueError("Service externalIPs must be a list of IP addresses")
                for value in external_ips:
                    try:
                        ip_address(value)
                    except ValueError as error:
                        raise ValueError("Service externalIPs contains an invalid IP address") from error
            ports = spec.get("ports")
            if ports is not None and (not isinstance(ports, list)
                                      or not all(isinstance(port, dict) for port in ports)):
                raise ValueError("Service ports must be a list of objects")
            for port in ports or []:
                node_port = port.get("nodePort")
                if node_port is not None and (type(node_port) is not int or not 0 <= node_port <= 65535):
                    raise ValueError("Service nodePort must be an integer from 0 to 65535")
            if service_type == "LoadBalancer":
                findings.append(("HIGH", address, "Service requests a LoadBalancer; review external reachability."))
            if service_type == "NodePort" or any(port.get("nodePort", 0) for port in ports or []):
                findings.append(("HIGH", address, "Service requests a node port; review node-level exposure."))
            if external_ips:
                findings.append(("HIGH", address, "Service specifies externalIPs; review external routing."))
            return
        if kind == "CronJob":
            spec = spec["jobTemplate"]["spec"]["template"]["spec"]
        elif kind != "Pod":
            spec = spec["template"]["spec"]
        if not isinstance(spec, dict):
            raise ValueError("Expected workload pod spec")
        if (spec.get("os") or {}).get("name", "linux") != "linux":
            raise ValueError("Kubernetes checks currently support Linux workloads only")

        def add(severity, target, message):
            findings.append((severity, target, message))

        validate_boolean_fields(spec, ["hostNetwork", "hostPID", "hostIPC", "shareProcessNamespace",
                                       "automountServiceAccountToken"])
        for field in ["hostNetwork", "hostPID", "hostIPC"]:
            if spec.get(field) is True:
                add("HIGH", address, f"Pod enables {field}.")
        if spec.get("shareProcessNamespace") is True:
            add("MEDIUM", address, "Pod shares a process namespace; review cross-container process visibility.")
        volumes = object_list(spec.get("volumes"), "Pod volumes")
        projected_tokens = []
        for volume in volumes:
            if "hostPath" in volume:
                add("HIGH", address, "Pod mounts a hostPath volume.")
            projected = volume.get("projected")
            if projected is None:
                continue
            if not isinstance(projected, dict):
                raise ValueError("Pod projected volume must be an object")
            sources = object_list(projected.get("sources"), "Pod projected.sources")
            for source in sources:
                if "serviceAccountToken" in source:
                    if not isinstance(source["serviceAccountToken"], dict):
                        raise ValueError("Pod projected serviceAccountToken must be an object")
                    projected_tokens.append(volume.get("name", "unnamed"))
        if projected_tokens:
            add("MEDIUM", address, "Pod explicitly projects a service-account token; review API identity access even when automount is disabled.")
        if spec.get("automountServiceAccountToken") is not False:
            add("MEDIUM", address, "Pod does not explicitly disable service-account token mounting.")
        pod_security = security_context(spec)
        validate_seccomp_profile(pod_security)
        validate_boolean_fields(pod_security, ["runAsNonRoot"])
        validate_user_id(pod_security)
        fs_group = pod_security.get("fsGroup")
        if fs_group is not None:
            if type(fs_group) is not int or fs_group < 0:
                raise ValueError("fsGroup must be a non-negative integer")
            if fs_group == 0:
                add("MEDIUM", address, "Pod explicitly selects root fsGroup 0; review volume file access.")
        supplemental_groups = pod_security.get("supplementalGroups")
        if supplemental_groups is not None:
            if (not isinstance(supplemental_groups, list)
                    or any(type(group_id) is not int or group_id < 0 for group_id in supplemental_groups)):
                raise ValueError("supplementalGroups must be a list of non-negative integers")
            if 0 in supplemental_groups:
                add("MEDIUM", address, "Pod explicitly includes root supplemental GID 0; review group-owned file access.")
        containers = spec.get("containers")
        if not isinstance(containers, list) or not containers:
            raise ValueError("Pod spec requires a nonempty containers list")
        for group in ["containers", "initContainers", "ephemeralContainers"]:
            entries = spec.get(group, [])
            if not isinstance(entries, list):
                raise ValueError("Expected container list")
            for container in entries:
                name = container.get("name")
                if not isinstance(name, str) or not name:
                    raise ValueError("Container requires a name")
                target = f"{address}/{group}/{name}"
                if check_resource_budgets and group != "ephemeralContainers":
                    resources = container.get("resources")
                    if resources is None:
                        resources = {}
                    if not isinstance(resources, dict):
                        raise ValueError("Container resources must be an object")
                    required = {"requests": ("cpu", "memory", "ephemeral-storage"),
                                "limits": ("memory", "ephemeral-storage")}
                    missing = []
                    for section, resource_names in required.items():
                        values = resources.get(section)
                        if values is None:
                            values = {}
                        if not isinstance(values, dict):
                            raise ValueError(f"Container resources.{section} must be an object")
                        for resource_name in resource_names:
                            value = values.get(resource_name)
                            if value is None:
                                missing.append(f"{section}.{resource_name}")
                            elif not ((isinstance(value, str) and value.strip()) or
                                      (type(value) is int and value > 0) or
                                      (type(value) is float and math.isfinite(value) and value > 0)):
                                raise ValueError(f"Container resources.{section}.{resource_name} must be a nonempty quantity")
                    if missing:
                        add("MEDIUM", target, "Container has no explicit resource budget for " + ", ".join(missing) + ".")
                image = container.get("image")
                if image is not None:
                    if not isinstance(image, str) or not image.strip():
                        raise ValueError("Container image must be a nonempty string")
                    # A registry port contains a colon too; only the final path
                    # component can contain the image tag.
                    image_name = image.rsplit("/", 1)[-1]
                    if "@sha256:" not in image:
                        tag = image_name.rsplit(":", 1)[-1] if ":" in image_name else None
                        if tag is None or tag == "latest":
                            add("MEDIUM", target, "Container image uses an implicit or latest tag; pin an immutable digest for reproducible deployments.")
                ports = container.get("ports")
                if ports is not None and (not isinstance(ports, list)
                                          or not all(isinstance(port, dict) for port in ports)):
                    raise ValueError("Container ports must be a list of objects")
                host_port_enabled = False
                for port in ports or []:
                    host_port = port.get("hostPort")
                    if host_port is not None:
                        if type(host_port) is not int or not 0 <= host_port <= 65535:
                            raise ValueError("Container hostPort must be an integer from 0 to 65535")
                        if host_port > 0:
                            host_port_enabled = True
                if host_port_enabled:
                    add("HIGH", target, "Container binds a hostPort; review node-level exposure.")
                security = security_context(container)
                validate_seccomp_profile(security)
                validate_boolean_fields(security, ["privileged", "allowPrivilegeEscalation",
                                                    "runAsNonRoot", "readOnlyRootFilesystem"])
                validate_user_id(security)
                if security.get("privileged") is True:
                    add("HIGH", target, "Container is privileged.")
                proc_mount = security.get("procMount")
                if proc_mount is not None and (not isinstance(proc_mount, str)
                                               or proc_mount not in {"Default", "Unmasked"}):
                    raise ValueError("Container procMount must be Default or Unmasked")
                if proc_mount == "Unmasked":
                    add("HIGH", target, "Container uses an unmasked /proc mount; review host process exposure.")
                if security.get("allowPrivilegeEscalation") is not False:
                    add("HIGH", target, "Container does not explicitly disable privilege escalation.")
                run_as_non_root = security.get("runAsNonRoot")
                if run_as_non_root is None:
                    run_as_non_root = pod_security.get("runAsNonRoot")
                if run_as_non_root is not True:
                    add("HIGH", target, "Container does not enforce runAsNonRoot.")
                run_as_user = security.get("runAsUser")
                if run_as_user is None:
                    run_as_user = pod_security.get("runAsUser")
                if run_as_user == 0:
                    add("HIGH", target, "Container explicitly selects root UID 0.")
                run_as_group = security.get("runAsGroup")
                if run_as_group is None:
                    run_as_group = pod_security.get("runAsGroup")
                if run_as_group == 0:
                    add("MEDIUM", target, "Container explicitly selects root GID 0; review group-owned file access.")
                if security.get("readOnlyRootFilesystem") is not True:
                    add("MEDIUM", target, "Container root filesystem is not explicitly read-only.")
                capabilities = security.get("capabilities")
                if capabilities is None:
                    capabilities = {}
                elif not isinstance(capabilities, dict):
                    raise ValueError("Container capabilities must be an object")
                for field in ["drop", "add"]:
                    values = capabilities.get(field)
                    if values is not None and (
                            not isinstance(values, list) or
                            not all(isinstance(value, str) for value in values)):
                        raise ValueError(f"Container capabilities.{field} must be a list of strings")
                if "ALL" not in (capabilities.get("drop") or []):
                    add("MEDIUM", target, "Container does not drop ALL Linux capabilities.")
                added_capabilities = capabilities.get("add") or []
                if "SYS_ADMIN" in added_capabilities:
                    add("HIGH", target, "Container adds SYS_ADMIN capability; review broad system privileges.")
                elif added_capabilities:
                    add("MEDIUM", target, "Container adds Linux capabilities; review necessity.")
                seccomp = security.get("seccompProfile")
                if seccomp is None:
                    seccomp = pod_security.get("seccompProfile")
                seccomp = seccomp or {}
                if seccomp.get("type") not in {"RuntimeDefault", "Localhost"}:
                    add("MEDIUM", target, "Container has no restricted seccomp profile.")

    inspect(document)
    return findings


def reject_duplicate_keys(pairs):
    """Reject ambiguous JSON objects at every nesting level."""
    result = {}
    for key, value in pairs:
        if key in result:
            # Do not echo arbitrary input keys or values into CI logs.
            raise ValueError("Duplicate JSON key; each object must have unique keys")
        result[key] = value
    return result


def reject_nonfinite_constant(value):
    """Reject Python's JSON extensions for non-finite numeric literals."""
    raise ValueError("Invalid JSON numeric constant; NaN and Infinity are not permitted")


def parse_finite_float(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("JSON number exceeds finite floating-point range")
    return number


def markdown_cell(value: str) -> str:
    """Encode punctuation so plan content cannot introduce Markdown or HTML."""
    return "".join(
        character if character.isalnum() or character == " " else f"&#{ord(character)};"
        for character in " ".join(str(value).split())
    )


def markdown_report(findings, threshold: str) -> str:
    counts = {level: sum(severity == level for severity, _, _ in findings)
              for level in SEVERITY_RANK}
    blocked = threshold != "none" and any(
        SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold.upper()]
        for severity, _, _ in findings)
    gate = "Informational (no failure threshold)" if threshold == "none" else (
        f"{'FAIL' if blocked else 'PASS'} (threshold: {threshold.upper()})")
    lines = ["# CloudMesh Sentinel report", "", f"Gate: {gate}", "",
             "| Total | HIGH | MEDIUM |", "| --- | --- | --- |",
             f"| {len(findings)} | {counts['HIGH']} | {counts['MEDIUM']} |", ""]
    if findings:
        lines += ["## Findings", "", "| Severity | Resource | Finding |",
                  "| --- | --- | --- |"]
        # Sort a copy: preserve the original order of text/JSON reports.
        for severity, address, message in sorted(
                findings, key=lambda item: (-SEVERITY_RANK[item[0]], item[1], item[2])):
            lines.append(f"| {severity} | {markdown_cell(address)} | {markdown_cell(message)} |")
    else:
        lines.append("No findings matched the implemented rules.")
    lines += ["", "This report covers implemented checks only; zero findings is not proof of security."]
    return "\n".join(lines)


def scan_file(path: Path, input_kind: str, check_resource_budgets=False):
    """Load and scan one file with the same strict parser used by every CLI."""
    if path == Path("-"):
        plan = json.load(sys.stdin, object_pairs_hook=reject_duplicate_keys,
                         parse_constant=reject_nonfinite_constant,
                         parse_float=parse_finite_float)
    else:
        with path.open(encoding="utf-8") as file:
            plan = json.load(file, object_pairs_hook=reject_duplicate_keys,
                             parse_constant=reject_nonfinite_constant,
                             parse_float=parse_finite_float)
    if input_kind == "kubernetes":
        return scan_kubernetes(plan, check_resource_budgets=check_resource_budgets)
    if input_kind != "terraform":
        raise ValueError("Unsupported input kind")
    if isinstance(plan, dict) and "kind" in plan and "resource_changes" not in plan:
        raise ValueError("Kubernetes documents require --input-kind kubernetes")
    if not isinstance(plan, dict) or not isinstance(plan.get("resource_changes", []), list):
        raise ValueError("Expected a plan object with a resource_changes list")
    return scan_plan(plan)


def sarif_report(reports, fail_on="none", source_root=None):
    """Export completed scans without embedding raw input or inventing line numbers."""
    root = Path(source_root).resolve() if source_root is not None else None
    if root is not None and not root.is_dir():
        raise ValueError("SARIF source root must be an existing directory")
    rules = {}
    results = []
    for source, kind, findings in reports:
        source_path = Path(source)
        if root is not None:
            try:
                source_path = source_path.resolve().relative_to(root)
            except ValueError:
                raise ValueError("SARIF input is outside the source root") from None
            source = source_path.as_posix()
        uri = source_path.as_uri() if source_path.is_absolute() else quote(source_path.as_posix(), safe="/")
        for severity, address, message in findings:
            rule_id = "cloudmesh/" + kind + "/" + hashlib.sha256(message.encode("utf-8")).hexdigest()[:16]
            rules[rule_id] = {"id": rule_id, "shortDescription": {"text": message}}
            identity = json.dumps([kind, source, severity, address, message], ensure_ascii=True)
            results.append({
                "ruleId": rule_id,
                "level": "error" if severity == "HIGH" else "warning",
                "message": {"text": str(address) + ": " + message},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
                "partialFingerprints": {"cloudmeshFinding/v1": hashlib.sha256(identity.encode("utf-8")).hexdigest()},
                "properties": {"severity": severity, "resource": address, "inputKind": kind},
            })
    blocked = fail_on != "none" and any(
        SEVERITY_RANK[result["properties"]["severity"]] >= SEVERITY_RANK[fail_on.upper()]
        for result in results)
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "CloudMesh Sentinel",
            "rules": [rules[key] for key in sorted(rules)]}},
            "results": results,
            "invocations": [{"executionSuccessful": True}],
            "properties": {"filesScanned": len(reports), "failOn": fail_on,
                "gate": "informational" if fail_on == "none" else ("fail" if blocked else "pass")}}]}


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Scan Terraform plan or Kubernetes resource JSON for infrastructure risks."
    )
    parser.add_argument("plan", type=Path, help="Path to Terraform plan or Kubernetes resource JSON; - reads stdin")
    parser.add_argument("--input-kind", choices=("terraform", "kubernetes"), default="terraform",
                        help="Input format (default: terraform); Kubernetes requires resource JSON")
    parser.add_argument("--format", choices=("text", "json", "markdown", "sarif"), default="text")
    parser.add_argument("--source-root", type=Path, help="Emit SARIF paths relative to this directory")
    parser.add_argument("--fail-on", choices=("none", "medium", "high"), default="none",
                        help="Exit 1 for findings at or above this severity (default: none)")
    parser.add_argument("--check-resource-budgets", action="store_true",
                        help="Review explicit Kubernetes CPU, memory, and ephemeral-storage budgets")
    args = parser.parse_args()
    if args.source_root is not None and args.format != "sarif":
        parser.error("--source-root requires --format sarif")
    if args.plan == Path("-") and args.source_root is not None:
        parser.error("--source-root requires a file path, not stdin")
    if args.check_resource_budgets and args.input_kind != "kubernetes":
        parser.error("--check-resource-budgets requires --input-kind kubernetes")

    try:
        findings = scan_file(args.plan, args.input_kind, check_resource_budgets=args.check_resource_budgets)
        if args.format == "sarif":
            source = "stdin" if args.plan == Path("-") else str(args.plan)
            report = sarif_report([(source, args.input_kind, findings)], args.fail_on, args.source_root)
    except (OSError, ValueError, TypeError, AttributeError, KeyError) as error:
        print(f"CloudMesh Sentinel: unable to scan plan: {error}", file=sys.stderr)
        return 2

    if args.format == "sarif":
        print(json.dumps(report, indent=2))
    elif args.format == "json":
        print(json.dumps({
            "schema_version": 1,
            "summary": {"total": len(findings), **{
                level: sum(severity == level for severity, _, _ in findings)
                for level in SEVERITY_RANK}},
            "findings": [{"severity": severity, "address": address, "message": message}
                         for severity, address, message in findings],
        }, indent=2))
    elif args.format == "markdown":
        print(markdown_report(findings, args.fail_on))
    else:
        print(f"CloudMesh Sentinel: {len(findings)} finding(s)\n")
        for severity, address, message in findings:
            print(f"[{severity}] {terminal_text(address)}")
            print(f"  {terminal_text(message)}\n")

    return int(args.fail_on != "none" and any(
        SEVERITY_RANK[severity] >= SEVERITY_RANK[args.fail_on.upper()]
        for severity, _, _ in findings))


if __name__ == "__main__":
    sys.exit(main())
