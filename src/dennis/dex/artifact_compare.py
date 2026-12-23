"""Compare independently verified DEX v2 scoped states in private workspaces."""
import json

from dennis.core.rehydrate import recover_verified_members
from dennis.dex.archive_reader import MAX_JSON, open_staged_archive
from dennis.dex.canonical_diff import generate_observed_diff_directories, is_binary_file, should_ignore_file
from dennis.dex.staging import operation_staging
from dennis.dex.packaging import (
    external_inventory,
    is_binary_payload,
)


def workspace_names(first, second):
    """Return distinct readable names, using full identities for collisions."""
    length = 6
    while first != second and first[:length] == second[:length]:
        length += 1
    a, b = '.directory_' + first[:length], '.directory_' + second[:length]
    if a == b:
        b += '_2'
    return a, b


def _scope(members):
    path = members.get('meta/dexscope.json')
    if path is None:
        return None
    if path.stat().st_size > MAX_JSON:
        raise ValueError('Scope metadata exceeds size limit')
    scope = json.loads(path.read_bytes())
    active = scope.get('active')
    if not isinstance(active, list) or not all(isinstance(x, str) for x in active):
        raise ValueError('Invalid scope metadata')
    return set(active)


def compare_dex_artifacts(first, second, *, keep_generated_files=False):
    with operation_staging(keep=keep_generated_files) as job:
        with open_staged_archive(first) as (manifest_a, _, members_a):
            with open_staged_archive(second) as (manifest_b, _, members_b):
                if manifest_a['meta']['version'] != 2 or manifest_b['meta']['version'] != 2:
                    raise ValueError('Scoped-state comparison requires two DEX v2 artifacts')
                identity_a = manifest_a['identity']['value']
                identity_b = manifest_b['identity']['value']
                name_a, name_b = workspace_names(identity_a, identity_b)
                tree_a, tree_b = job / name_a, job / name_b
                recover_verified_members(members_a, tree_a, include_helpers=False)
                recover_verified_members(members_b, tree_b, include_helpers=False)
                diff = generate_observed_diff_directories(tree_a, tree_b)
                embedded_a = {
                    n[len('payload/files/'):]
                    for n in members_a
                    if n.startswith('payload/files/')
                }
                embedded_b = {
                    n[len('payload/files/'):]
                    for n in members_b
                    if n.startswith('payload/files/')
                }

                external_a = external_inventory(members_a)
                external_b = external_inventory(members_b)

                paths_a = embedded_a | set(external_a)
                paths_b = embedded_b | set(external_b)
                # A missing file can mean it fell outside scope. Do not report it
                # as a physical deletion or creation without evidence.
                unpaired = {'only_a': sorted(paths_a - paths_b), 'only_b': sorted(paths_b - paths_a)}
                diff['payload']['files'] = [f for f in diff['payload']['files'] if f['path'] in paths_a & paths_b]
                scope_a, scope_b = _scope(members_a), _scope(members_b)
                scope = None if scope_a is None or scope_b is None else {
                    'added': sorted(scope_b - scope_a), 'removed': sorted(scope_a - scope_b)}
                binary = []
                binary_paths = set()

                for relative in sorted(paths_a & paths_b):
                    key = 'payload/files/' + relative
                    a, b = tree_a / relative, tree_b / relative

                    opaque = (
                        relative in external_a
                        or relative in external_b
                        or is_binary_file(a)
                        or is_binary_file(b)
                        or should_ignore_file(a.relative_to(tree_a))
                        or is_binary_payload(members_a[key], relative)
                        or is_binary_payload(members_b[key], relative)
                    )

                    if not opaque:
                        continue

                    binary_paths.add(relative)

                    hash_a = (
                        external_a[relative]
                        if relative in external_a
                        else members_a.sha256[key]
                    )
                    hash_b = (
                        external_b[relative]
                        if relative in external_b
                        else members_b.sha256[key]
                    )

                    if hash_a != hash_b:
                        binary.append({
                            'path': relative,
                            'a_sha256': hash_a,
                            'b_sha256': hash_b,
                        })

                diff['payload']['files'] = [
                    entry for entry in diff['payload']['files']
                    if entry['path'] not in binary_paths
                ]
                return {'type': 'dennis.dex.scoped-comparison.v1',
                        'artifacts': {'a': {'identity': identity_a, 'lineage': manifest_a['lineage']},
                                      'b': {'identity': identity_b, 'lineage': manifest_b['lineage']}},
                        'physical_changes': diff, 'unpaired_scoped_files': unpaired,
                        'scope_changes': scope, 'binary_or_ignored_changes': binary}
