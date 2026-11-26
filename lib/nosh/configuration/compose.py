"""Deterministic composition of the bundled, single-stage Nosh capabilities."""
import argparse
import json
import re
from pathlib import Path


def catalog(root):
    value = json.loads((Path(root) / 'config/nosh-capabilities.json').read_text())
    if not isinstance(value, dict) or value.get('schemaVersion') != 1 or not isinstance(value.get('capabilities'), list):
        raise ValueError('Unsupported capability catalog')
    entries = value['capabilities']
    seen = set()
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get('id'), str) or not isinstance(entry.get('label'), str):
            raise ValueError('Invalid capability catalog entry')
        name = entry['id']
        if not re.fullmatch('[a-z][a-z0-9-]*', name) or name in seen or entry['dockerfile'] != f'docker/Dockerfile.nosh-{name}':
            raise ValueError('Invalid capability catalog entry')
        seen.add(name)
    return entries


def normalize(root, selected):
    entries = catalog(root)
    selected = list(selected)
    if len(selected) != len(set(selected)) or set(selected) - {e['id'] for e in entries}:
        raise ValueError('Unknown or duplicate image capability')
    for entry in entries:
        if entry['id'] in selected and set(entry.get('conflicts', [])) & set(selected):
            raise ValueError(f"Conflicting image features: {entry['id']}")
    return [e['id'] for e in entries if e['id'] in selected]


def default_tag(root, selected):
    prefix = 'nosh' if Path(root).resolve() == Path('/usr/lib/notty/nosh') else 'nosh-dev'
    return '-'.join([prefix, *normalize(root, selected)])


def capability_body(root, name):
    text = (root / f'docker/Dockerfile.nosh-{name}').read_text()
    stages = list(re.finditer(r'^[ \t]*FROM[ \t]+[^\r\n]*', text, re.M | re.I))
    if len(stages) != 1 or not re.fullmatch(r'\s*FROM\s+\$\{NOSH_IMAGE\}\s*', stages[0].group(), re.I):
        raise ValueError(f'{name}: capability must have one FROM ${{NOSH_IMAGE}} stage')
    header = text[:stages[0].start()]
    if any(line.strip() and not line.lstrip().startswith('#') and not re.fullmatch(r'ARG\s+NOSH_IMAGE(?:=.*)?', line.strip()) for line in header.splitlines()):
        raise ValueError(f'{name}: unsupported global instructions')
    body = text[stages[0].end():]
    if re.search(r'--from=(?!nosh-tool-cache\b)|^\s*(?:ONBUILD|ENTRYPOINT|CMD)\b', body, re.M | re.I):
        raise ValueError(f'{name}: unsupported capability instructions')
    return body


def recipe(root, selected, target='local'):
    root = Path(root)
    selected = normalize(root, selected)
    base = (root / 'docker/Dockerfile.nosh').read_text()
    targets = re.findall(r'^FROM\s+\S+\s+AS\s+(\S+)\s*$', base, re.M | re.I)
    if target not in targets or target.startswith('nosh-compose-'):
        raise ValueError('Unknown base target')
    services = [e['id'] for e in catalog(root) if e.get('category') == 'service' and e['id'] in selected]
    if target == 'base' and set(selected) - set(services):
        raise ValueError('The lean runtime base cannot include development features; use feature-base for DEV/BUILD')
    output = [base, f'\nFROM {target} AS nosh-compose-base\n']
    parent = 'nosh-compose-base'
    for name in selected:
        body = capability_body(root, name)
        stage = f'nosh-compose-{name}'
        output.append(f'\nFROM {parent} AS {stage}\n' + body)
        parent = stage
    output.append(f'\nFROM {parent} AS nosh-composed\nLABEL io.notty.capabilities="{",".join(selected)}" io.notty.base-target="{target}"\n')
    if services:
        output.append('CMD ' + json.dumps(['node', '/app/scripts/nosh-services.mjs', '--services', ','.join(services), '--']))
    return '\n'.join(output)


def project_recipe(root, source, selected, target=''):
    """Append capabilities after the selected project stage, in one build.

    Keep the original context and COPY instructions untouched. Bundled COPY
    inputs come from a separate named context supplied by the build wrapper.
    Reject syntax we cannot safely identify instead of composing the wrong stage.
    """
    selected = normalize(root, selected)
    if not selected:
        raise ValueError('Project composition requires at least one feature')
    if re.search(r'(?im)^\s*#\s*escape\s*=\s*`|<<', source):
        raise ValueError('Feature composition does not support Dockerfile heredocs or backtick escapes')
    # Offset map lets us inspect continued FROM lines without rewriting RUN,
    # comments, shell quoting, or other original instructions.
    characters, offsets = [], []
    cursor = 0
    for continuation in re.finditer(r'\\\r?\n', source):
        characters.extend(source[cursor:continuation.start()])
        offsets.extend(range(cursor, continuation.start()))
        characters.append(' ')
        offsets.append(continuation.start())
        cursor = continuation.end()
    characters.extend(source[cursor:])
    offsets.extend(range(cursor, len(source)))
    offsets.append(len(source))
    logical = ''.join(characters)
    stages = list(re.finditer(
        r'(?im)^[ \t]*FROM[ \t]+(?:--platform=\S+[ \t]+)?\S+'
        r'(?:[ \t]+AS[ \t]+([A-Za-z0-9_.-]+))?[ \t]*(?:#[^\r\n]*)?$', logical))
    if not stages or len(stages) != len(re.findall(r'(?im)^\s*FROM\s', logical)):
        raise ValueError('Cannot identify project Dockerfile stages for feature composition')
    aliases = {stage.group(1).lower(): index for index, stage in enumerate(stages) if stage.group(1)}
    if any(name.startswith('nosh-compose-') or name in ('nosh-composed', 'nosh-feature-resources') for name in aliases):
        raise ValueError('Project Dockerfile uses a reserved Nosh composition stage name')
    if target and target.lower() not in aliases:
        raise ValueError(f'Unknown project build target: {target}')
    chosen = stages[aliases[target.lower()]] if target else stages[-1]
    parent = chosen.group(1)
    if not parent:
        # Assign a name to the final FROM, preserving its inline comment.
        header, separator, comment = chosen.group().partition('#')
        replacement = header.rstrip() + ' AS nosh-compose-project'
        if separator:
            replacement += ' #' + comment
        source = source[:offsets[chosen.start()]] + replacement + source[offsets[chosen.end()]:]
        parent = 'nosh-compose-project'
    output = [source]
    for name in selected:
        body = capability_body(Path(root), name)
        body = re.sub(r'(?im)^([ \t]*)COPY[ \t]+(?!\-\-from=)', r'\1COPY --from=nosh-feature-resources ', body)
        if re.search(r'(?im)^\s*ADD\s', body):
            raise ValueError(f'{name}: feature ADD instructions are unsupported')
        stage = f'nosh-compose-{name}'
        output.append(f'\nFROM {parent} AS {stage}\n' + body)
        parent = stage
    output.append(f'\nFROM {parent} AS nosh-composed\n'
                  f'LABEL io.notty.capabilities="{",".join(selected)}"\n')
    return '\n'.join(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', required=True, type=Path)
    parser.add_argument('--capabilities', default='')
    parser.add_argument('--target', default='local')
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--print-tag', action='store_true')
    args = parser.parse_args()
    try:
        value = recipe(args.root, args.capabilities.split(',') if args.capabilities else [], args.target)
        args.output.write_text(value)
        if args.print_tag:
            print(default_tag(args.root, args.capabilities.split(',') if args.capabilities else []))
    except (OSError, ValueError, KeyError) as error:
        parser.exit(2, f'nosh compose: {error}\n')
