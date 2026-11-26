"""Validate untrusted OCI/Docker archives without extracting their layers."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tarfile

from .contract import BuildError

MAX_MEMBERS = 100000
MAX_JSON = 16 * 1024 ** 2


def check_headers(stream, size, check_cancelled):
    """Bound extension headers before tarfile allocates PAX/long-name data."""
    position = 0
    count = 0
    metadata = 0
    while position + 512 <= size:
        check_cancelled()
        stream.seek(position)
        header = stream.read(512)
        if header == b'\0' * 512:
            return
        count += 1
        if count > MAX_MEMBERS * 3:
            raise BuildError('too many archive headers')
        try:
            length = tarfile.nti(header[124:136])
        except (ValueError, tarfile.InvalidHeaderError) as error:
            raise BuildError('invalid archive header size') from error
        if length < 0 or length > size or position + 512 + length > size:
            raise BuildError('archive header exceeds available bytes')
        if header[156:157] in (b'x', b'g', b'L', b'K'):
            metadata += length
            if length > 1024 ** 2 or metadata > MAX_JSON:
                raise BuildError('archive extension metadata exceeds quota')
        position += 512 + ((length + 511) // 512) * 512
    if position != size:
        raise BuildError('truncated archive header')


def member_name(name):
    if not isinstance(name, str) or '\\' in name or any(ord(c) < 32 for c in name):
        raise BuildError('unsafe archive member name')
    path = PurePosixPath(name)
    if path.is_absolute() or '..' in path.parts or len(name) > 4096:
        raise BuildError('archive member escapes its root')
    return str(path)


def validate_archive(path, image_format, maximum, check_cancelled=lambda: None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        initial = os.fstat(fd)
        if (not stat.S_ISREG(initial.st_mode) or initial.st_nlink != 1
                or initial.st_size <= 0 or initial.st_size > maximum):
            raise BuildError('image archive must be a bounded regular file')
        archive_digest = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            check_cancelled()
            archive_digest.update(chunk)
        check_headers(stream, initial.st_size, check_cancelled)
        stream.seek(0)
        members = {}
        count = 0
        expanded = 0
        try:
            with tarfile.open(fileobj=stream, mode='r:') as archive:
                while True:
                    check_cancelled()
                    member = archive.next()
                    if member is None:
                        break
                    count += 1
                    name = member_name(member.name)
                    if count > MAX_MEMBERS or name in members:
                        raise BuildError('too many or duplicate archive members')
                    if not (member.isdir() or member.isreg()) or member.issparse():
                        raise BuildError('image archive contains links or special files')
                    if member.size < 0 or member.size > maximum:
                        raise BuildError('archive member exceeds quota')
                    expanded += member.size
                    if expanded > maximum:
                        raise BuildError('archive contents exceed quota')
                    digest = hashlib.sha256()
                    if member.isreg():
                        source = archive.extractfile(member)
                        remaining = member.size
                        while remaining:
                            check_cancelled()
                            chunk = source.read(min(1024 * 1024, remaining))
                            if not chunk:
                                raise BuildError('truncated image archive')
                            digest.update(chunk)
                            remaining -= len(chunk)
                        source.close()
                    members[name] = dict(size=member.size, offset=member.offset_data,
                                         sha256=digest.hexdigest(), file=member.isreg())
                    # tarfile otherwise retains all TarInfo/PAX objects.
                    archive.members.clear()
        except (tarfile.TarError, EOFError, OSError) as error:
            raise BuildError(f'invalid image archive: {error}') from error

        json_bytes = 0

        def read_document(name):
            nonlocal json_bytes
            name = member_name(name)
            info = members.get(name)
            if not info or not info['file'] or info['size'] > MAX_JSON:
                raise BuildError(f'missing or oversized image metadata: {name}')
            json_bytes += info['size']
            if json_bytes > 64 * 1024 ** 2:
                raise BuildError('image metadata exceeds total quota')
            stream.seek(info['offset'])
            try:
                return json.loads(stream.read(info['size']))
            except (ValueError, UnicodeError) as error:
                raise BuildError(f'invalid image metadata: {name}') from error

        tags = []
        platforms = []
        if image_format == 'oci':
            layout = read_document('oci-layout')
            if not isinstance(layout, dict) or layout.get('imageLayoutVersion') != '1.0.0':
                raise BuildError('unsupported OCI image layout')
            for name, info in members.items():
                if info['file'] and name.startswith('blobs/'):
                    match = re.fullmatch(r'blobs/sha256/([a-f0-9]{64})', name)
                    if not match or match[1] != info['sha256']:
                        raise BuildError('OCI blob digest mismatch or unsupported digest algorithm')
            visited = set()

            index_types = ('application/vnd.oci.image.index.v1+json', 'application/vnd.docker.distribution.manifest.list.v2+json')
            manifest_types = ('application/vnd.oci.image.manifest.v1+json', 'application/vnd.docker.distribution.manifest.v2+json')
            config_types = ('application/vnd.oci.image.config.v1+json', 'application/vnd.docker.container.image.v1+json')
            layer_types = ('application/vnd.oci.image.layer.v1.tar', 'application/vnd.oci.image.layer.v1.tar+gzip',
                           'application/vnd.oci.image.layer.v1.tar+zstd', 'application/vnd.docker.image.rootfs.diff.tar.gzip',
                           'application/vnd.docker.image.rootfs.diff.tar')

            def descriptor(value, depth=0, role='image'):

                if not isinstance(value, dict) or depth > 8:
                    raise BuildError('invalid or excessively nested OCI descriptor')
                digest = value.get('digest', '')
                if (not re.fullmatch(r'sha256:[a-f0-9]{64}', str(digest))
                        or type(value.get('size')) is not int or value.get('urls')):
                    raise BuildError('invalid or external OCI blob reference')
                name = 'blobs/sha256/' + digest.split(':')[1]
                info = members.get(name)
                if not info or not info['file'] or value['size'] != info['size']:
                    raise BuildError('OCI referenced blob is missing or size differs')
                media = value.get('mediaType')
                allowed = {'image': index_types + manifest_types, 'config': config_types, 'layer': layer_types}[role]
                if media not in allowed:
                    raise BuildError(f'invalid OCI {role} media type')
                if digest in visited:
                    return
                visited.add(digest)
                if media in ('application/vnd.oci.image.index.v1+json',
                             'application/vnd.docker.distribution.manifest.list.v2+json'):
                    index(read_document(name), depth + 1)
                elif media in ('application/vnd.oci.image.manifest.v1+json',
                               'application/vnd.docker.distribution.manifest.v2+json'):
                    doc = read_document(name)
                    if not isinstance(doc, dict) or doc.get('schemaVersion') != 2 or not isinstance(doc.get('layers'), list):
                        raise BuildError('invalid OCI image manifest')
                    descriptor(doc.get('config'), depth + 1, 'config')
                    config_name = 'blobs/sha256/' + doc['config']['digest'].split(':')[1]
                    config = read_document(config_name)
                    if (not isinstance(config, dict) or config.get('os') != 'linux'
                            or config.get('architecture') not in ('amd64', 'arm64')
                            or not isinstance(config.get('rootfs'), dict)
                            or config['rootfs'].get('type') != 'layers'):
                        raise BuildError('invalid OCI image configuration')
                    diffs = config['rootfs'].get('diff_ids')
                    if (not isinstance(diffs, list) or len(diffs) != len(doc['layers'])
                            or any(not re.fullmatch(r'sha256:[a-f0-9]{64}', str(item)) for item in diffs)):
                        raise BuildError('OCI layer/config mismatch')
                    actual_platform = f"{config['os']}/{config['architecture']}"
                    platforms.append(actual_platform)
                    claimed = value.get('platform')
                    if claimed and (not isinstance(claimed, dict) or actual_platform != f"{claimed.get('os')}/{claimed.get('architecture')}"):
                        raise BuildError('OCI index platform differs from image configuration')
                    for layer in doc['layers']:
                        descriptor(layer, depth + 1, 'layer')
                elif media not in ('application/vnd.oci.image.config.v1+json',
                                   'application/vnd.docker.container.image.v1+json',
                                   'application/vnd.oci.image.layer.v1.tar',
                                   'application/vnd.oci.image.layer.v1.tar+gzip',
                                   'application/vnd.oci.image.layer.v1.tar+zstd',
                                   'application/vnd.docker.image.rootfs.diff.tar.gzip',
                                   'application/vnd.docker.image.rootfs.diff.tar'):
                    raise BuildError('unsupported OCI blob media type')

            def index(doc, depth=0):
                if (not isinstance(doc, dict) or doc.get('schemaVersion') != 2
                        or not isinstance(doc.get('manifests'), list) or not doc['manifests']):
                    raise BuildError('invalid OCI image index')
                for entry in doc['manifests']:
                    descriptor(entry, depth)
                    annotations = entry.get('annotations', {})
                    if not isinstance(annotations, dict):
                        raise BuildError('invalid OCI annotations')
                    tag = annotations.get('org.opencontainers.image.ref.name')
                    if tag:
                        tags.append(tag)

            index(read_document('index.json'))
        elif image_format == 'docker':
            manifest = read_document('manifest.json')
            if not isinstance(manifest, list) or not manifest or len(manifest) > 64:
                raise BuildError('invalid Docker archive manifest')
            for image in manifest:
                if not isinstance(image, dict) or not isinstance(image.get('Layers'), list):
                    raise BuildError('invalid Docker archive image')
                config = read_document(image.get('Config'))
                layers = image['Layers']
                if (not isinstance(config, dict) or config.get('os') != 'linux'
                        or config.get('architecture') not in ('amd64', 'arm64')
                        or not isinstance(config.get('rootfs'), dict)
                        or config['rootfs'].get('type') != 'layers'):
                    raise BuildError('invalid Docker image configuration')
                diffs = config['rootfs'].get('diff_ids')
                if not isinstance(diffs, list) or len(diffs) != len(layers):
                    raise BuildError('Docker image layer/config mismatch')
                for name, expected in zip(layers, diffs):
                    info = members.get(member_name(name))
                    if not info or not info['file'] or expected != 'sha256:' + info['sha256']:
                        raise BuildError('Docker layer digest mismatch')
                image_tags = image.get('RepoTags') or []
                if not isinstance(image_tags, list):
                    raise BuildError('invalid Docker image tags')
                tags.extend(image_tags)
                platforms.append(f"{config['os']}/{config['architecture']}")
        else:
            raise BuildError('unsupported image archive format')
        if any(not isinstance(tag, str) or len(tag) > 255 or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/-]*', tag) for tag in tags):
            raise BuildError('invalid image tag in archive')
        final = os.fstat(fd)
        if (initial.st_ino, initial.st_size, initial.st_mtime_ns, initial.st_ctime_ns) != (
                final.st_ino, final.st_size, final.st_mtime_ns, final.st_ctime_ns):
            raise BuildError('archive changed during validation')
        return dict(name=Path(path).name, size=initial.st_size, sha256=archive_digest.hexdigest(),
                    format=image_format, tags=sorted(set(tags)), platforms=sorted(set(platforms)))
