"""Conservative analysis of Windows filesystem ACL entries."""

DIRECTORY_WRITE_RIGHTS_MASK = (
    0x00000002  # FILE_ADD_FILE / CreateFiles
    | 0x00000004  # FILE_ADD_SUBDIRECTORY / CreateDirectories
    | 0x00000010  # WriteExtendedAttributes
    | 0x00000040  # DeleteSubdirectoriesAndFiles
    | 0x00000100  # WriteAttributes
    | 0x00010000  # Delete
    | 0x00040000  # ChangePermissions / WriteDac
    | 0x00080000  # TakeOwnership / WriteOwner
    | 0x10000000  # GenericAll
    | 0x40000000  # GenericWrite
)

# Rights relevant when a missing executable file must be created in this
# directory. FILE_ADD_SUBDIRECTORY (0x4) is deliberately not included.
DIRECTORY_FILE_CREATION_RIGHTS_MASK = (
    0x00000002  # FILE_ADD_FILE
    | 0x00040000  # WRITE_DAC
    | 0x00080000  # WRITE_OWNER
    | 0x10000000  # GENERIC_ALL
    | 0x40000000  # GENERIC_WRITE
)

FILE_WRITE_RIGHTS_MASK = (
    0x00000002  # WriteData
    | 0x00000004  # AppendData
    | 0x00000010  # WriteExtendedAttributes
    | 0x00000100  # WriteAttributes
    | 0x00010000  # Delete
    | 0x00040000  # ChangePermissions / WriteDac
    | 0x00080000  # TakeOwnership / WriteOwner
    | 0x10000000  # GenericAll
    | 0x40000000  # GenericWrite
)

PRIVILEGED_SIDS = {
    "S-1-5-18",  # Local System
    "S-1-5-32-544",  # Built-in Administrators
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
    # NT SERVICE\TrustedInstaller
}


def _rights_labels(rights_mask: int, object_type: str) -> list[str]:
    """Describe access-mask bits using file- or directory-specific names."""
    if object_type == "directory":
        labels = (
            (0x00000002, "FILE_ADD_FILE (criar ficheiros)"),
            (0x00000004, "FILE_ADD_SUBDIRECTORY (criar subdiretórios)"),
            (0x00000010, "FILE_WRITE_EA (alterar atributos estendidos)"),
            (0x00000040, "FILE_DELETE_CHILD (eliminar itens filhos)"),
            (0x00000100, "FILE_WRITE_ATTRIBUTES (alterar atributos)"),
            (0x00010000, "DELETE (eliminar o diretório)"),
            (0x00040000, "WRITE_DAC (alterar a DACL)"),
            (0x00080000, "WRITE_OWNER (alterar o proprietário)"),
            (0x10000000, "GENERIC_ALL (controlo total)"),
            (0x40000000, "GENERIC_WRITE (escrita genérica)"),
        )
    else:
        labels = (
            (0x00000002, "FILE_WRITE_DATA (escrever dados)"),
            (0x00000004, "FILE_APPEND_DATA (acrescentar dados)"),
            (0x00000010, "FILE_WRITE_EA (alterar atributos estendidos)"),
            (0x00000100, "FILE_WRITE_ATTRIBUTES (alterar atributos)"),
            (0x00010000, "DELETE (eliminar o ficheiro)"),
            (0x00040000, "WRITE_DAC (alterar a DACL)"),
            (0x00080000, "WRITE_OWNER (alterar o proprietário)"),
            (0x10000000, "GENERIC_ALL (controlo total)"),
            (0x40000000, "GENERIC_WRITE (escrita genérica)"),
        )
    return [label for bit, label in labels if rights_mask & bit]


def _inconclusive_result(reason: str, scope: str = "filesystem_write") -> dict:
    return {
        "status": "inconclusive",
        "reason": reason,
        "scope": scope,
        "potential_write_aces": [],
        "privileged_write_aces": [],
        "deny_write_aces": [],
        "unresolved_write_aces": [],
        "ignored_non_file_creation_aces": [],
        "unresolved_aces": 0,
        "effective_access_confirmed": False,
    }


def _analyze_acl(
    acl_data: dict,
    object_type: str,
    write_rights_mask: int,
    *,
    ignored_write_rights_mask: int = 0,
    scope: str = "filesystem_write",
) -> dict:
    """Classify selected ACEs without claiming that access is effective."""
    if object_type not in {"file", "directory"}:
        return _inconclusive_result("Unsupported filesystem object type.", scope)

    if not isinstance(acl_data, dict):
        return _inconclusive_result("Invalid ACL data.", scope)

    if acl_data.get("status") != "success":
        return _inconclusive_result(
            acl_data.get("error", "ACL collection was unsuccessful."),
            scope,
        )

    access_rules = acl_data.get("access_rules")
    if not isinstance(access_rules, list):
        return _inconclusive_result(
            "ACL access rules are missing or invalid.",
            scope,
        )

    potential_write_aces = []
    privileged_write_aces = []
    deny_write_aces = []
    unresolved_write_aces = []
    ignored_non_file_creation_aces = []
    unresolved_aces = 0

    for rule in access_rules:
        if not isinstance(rule, dict):
            unresolved_aces += 1
            continue

        inheritance_flags = str(rule.get("inheritance_flags", ""))
        propagation_flags = str(rule.get("propagation_flags", ""))
        if "InheritOnly" in propagation_flags:
            continue

        try:
            rights_mask = int(rule.get("rights_value")) & 0xFFFFFFFF
        except (TypeError, ValueError):
            unresolved_aces += 1
            continue

        relevant_rights = rights_mask & write_rights_mask
        ignored_rights = rights_mask & ignored_write_rights_mask
        if not relevant_rights:
            if ignored_rights:
                ignored_non_file_creation_aces.append({
                    "identity": rule.get("identity"),
                    "identity_sid": rule.get("identity_sid"),
                    "access_type": rule.get("access_type"),
                    "rights_value": rights_mask,
                    "rights_labels": _rights_labels(ignored_rights, object_type),
                    "inheritance_flags": inheritance_flags,
                    "propagation_flags": rule.get("propagation_flags"),
                    "is_inherited": rule.get("is_inherited"),
                    "reason": (
                        "Este direito de diretório não permite criar um ficheiro "
                        "no diretório."
                    ),
                })
            continue

        access_type = str(rule.get("access_type", "")).lower()
        identity_sid = rule.get("identity_sid")
        evidence = {
            "identity": rule.get("identity"),
            "identity_sid": identity_sid,
            "access_type": rule.get("access_type"),
            "rights_value": rights_mask,
            "rights_labels": _rights_labels(relevant_rights, object_type),
            "inheritance_flags": inheritance_flags,
            "propagation_flags": rule.get("propagation_flags"),
            "is_inherited": rule.get("is_inherited"),
        }

        if not identity_sid:
            unresolved_aces += 1

        if access_type == "deny":
            deny_write_aces.append(evidence)
            continue

        if access_type != "allow":
            unresolved_aces += 1
            continue

        normalized_sid = (
            str(identity_sid).strip().upper()
            if identity_sid
            else None
        )
        if not normalized_sid:
            unresolved_write_aces.append(evidence)
            continue

        if normalized_sid in PRIVILEGED_SIDS:
            privileged_write_aces.append(evidence)
        else:
            potential_write_aces.append(evidence)

    if potential_write_aces:
        assessment = "potential_write_permissions_detected"
        reason = (
            "Foi observada uma ACE Allow de um principal não classificado como "
            "privilegiado com direitos relevantes para a operação avaliada."
        )
    elif unresolved_aces:
        assessment = "inconclusive"
        reason = (
            "Existem ACEs relevantes cuja identidade ou interpretação não foi "
            "resolvida."
        )
    elif privileged_write_aces:
        assessment = "privileged_write_permissions_only"
        reason = "Só foram observadas ACEs relevantes de principais privilegiados."
    else:
        assessment = "no_allow_write_permissions_detected"
        reason = "Não foram observadas ACEs Allow relevantes para a operação avaliada."

    if scope == "candidate_file_creation" and ignored_non_file_creation_aces:
        reason += (
            " Foram também observadas permissões de diretório que não permitem "
            "criar um ficheiro; estas foram apresentadas separadamente."
        )

    return {
        "status": "success",
        "assessment": assessment,
        "reason": reason,
        "scope": scope,
        "potential_write_aces": potential_write_aces,
        "privileged_write_aces": privileged_write_aces,
        "deny_write_aces": deny_write_aces,
        "unresolved_write_aces": unresolved_write_aces,
        "ignored_non_file_creation_aces": ignored_non_file_creation_aces,
        "unresolved_aces": unresolved_aces,
        "effective_access_confirmed": False,
    }


def analyze_filesystem_acl(acl_data: dict, object_type: str = "directory") -> dict:
    """Classify broad write-related ACEs using the selected object type."""
    write_rights_mask = (
        FILE_WRITE_RIGHTS_MASK
        if object_type == "file"
        else DIRECTORY_WRITE_RIGHTS_MASK
    )
    return _analyze_acl(
        acl_data,
        object_type,
        write_rights_mask,
    )


def analyze_directory_acl_for_file_creation(acl_data: dict) -> dict:
    """Assess whether directory ACEs could permit creating a file in it.

    FILE_ADD_FILE (0x2) is distinct from FILE_ADD_SUBDIRECTORY (0x4).
    DACL/owner control and generic write/full-control rights are also retained
    as potential paths for changing or granting the needed directory access.
    """
    ignored_rights_mask = (
        DIRECTORY_WRITE_RIGHTS_MASK
        & ~DIRECTORY_FILE_CREATION_RIGHTS_MASK
    )
    return _analyze_acl(
        acl_data,
        "directory",
        DIRECTORY_FILE_CREATION_RIGHTS_MASK,
        ignored_write_rights_mask=ignored_rights_mask,
        scope="candidate_file_creation",
    )


def analyze_directory_acl(acl_data: dict) -> dict:
    """Backward-compatible wrapper for the general directory ACL analysis."""
    return analyze_filesystem_acl(acl_data)
