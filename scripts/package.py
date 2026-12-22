"""Package a clean NativeP2P checkout, optionally with runtime or desktop SDK."""
import argparse
from pathlib import Path
import hashlib
import json
import os
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--runtime', action='store_true', help='Also package the built Windows programs')
parser.add_argument('--sdk', action='store_true', help='Package and smoke-test the installed desktop SDK')
parser.add_argument('--output', type=Path, default=ROOT / 'dist')
parser.add_argument('--build-dir', type=Path, default=ROOT / 'build-desktop')
parser.add_argument('--openssl-root', type=Path, default=os.environ.get('OPENSSL_ROOT_DIR'))
parser.add_argument('--openssl-license', type=Path, default=os.environ.get('OPENSSL_LICENSE_FILE'))
args = parser.parse_args()
if args.sdk and not args.openssl_root:
    parser.error('--sdk requires --openssl-root or OPENSSL_ROOT_DIR')
OUT = args.output.resolve()
OUT.mkdir(parents=True, exist_ok=True)


def git_output(*arguments):
    with tempfile.TemporaryFile() as output:
        subprocess.run(['git', '-C', str(ROOT), *arguments], stdout=output, check=True)
        output.seek(0)
        return output.read()


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def archive(name, entries, metadata):
    destination = OUT / name
    if destination.exists():
        raise RuntimeError('Archive already exists; select a fresh dist directory: ' + name)
    records = [{'path': member, 'bytes': path.stat().st_size, 'sha256': digest(path)}
               for path, member in entries]
    metadata = dict(metadata, files=records)
    with zipfile.ZipFile(destination, 'x', zipfile.ZIP_DEFLATED, compresslevel=8) as output:
        for path, member in entries:
            output.write(path, member)
        output.writestr('DELIVERY.json', json.dumps(metadata, indent=2) + '\n')
    with zipfile.ZipFile(destination) as output:
        if output.testzip() is not None:
            raise RuntimeError('ZIP CRC check failed')
        for record in records:
            if hashlib.sha256(output.read(record['path'])).hexdigest() != record['sha256']:
                raise RuntimeError('Archive readback differs: ' + record['path'])
    return {'name': name, 'bytes': destination.stat().st_size, 'sha256': digest(destination)}


if git_output('status', '--porcelain', '--untracked-files=normal').strip():
    raise RuntimeError('Commit the source tree before packaging')
if (OUT / 'SHA256.txt').exists():
    raise RuntimeError('Select a fresh output directory with --output')
tracked = [name.decode('utf-8') for name in git_output('ls-files', '-z').split(b'\0') if name]
revision = git_output('rev-parse', 'HEAD').decode('ascii').strip()
metadata = {'format': 'NativeP2PDelivery/v1', 'project': 'NativeP2P', 'git_revision': revision}
source = [(ROOT / name, 'native-p2p/' + name) for name in tracked]
archives = [archive('native-p2p-source.zip', source, metadata)]
if args.sdk:
    import desktop_sdk
    with tempfile.TemporaryDirectory(prefix='np2p-sdk-') as temp:
        prefix = Path(temp)
        sdk = desktop_sdk.stage(prefix, args.build_dir, args.openssl_root, args.openssl_license, revision)
        name = 'native-p2p-sdk-{version}-{platform}.zip'.format(**sdk)
        entries = [(p, p.relative_to(prefix).as_posix()) for p in sorted(prefix.rglob('*')) if p.is_file()]
        archives.append(archive(name, entries, dict(metadata, sdk=sdk)))
        desktop_sdk.verify(OUT / name, sdk)
if args.runtime:
    if args.openssl_license is None or not args.openssl_license.is_file():
        raise RuntimeError('--openssl-license or OPENSSL_LICENSE_FILE must identify the OpenSSL license')
    binary_names = ['p2p_peer.exe', 'p2p_signal.exe', 'p2p_ice_server.exe', 'p2p_tests.exe',
                    'p2p_prediction_fixture.exe', 'libcrypto-3-x64.dll', 'libssl-3-x64.dll']
    runtime = [(ROOT / 'build/bin' / name, 'bin/' + name) for name in binary_names]
    runtime += [(ROOT / name, name) for name in ('README.md', 'THIRD_PARTY_NOTICES.md')]
    runtime += [(ROOT / 'third_party/libjuice/LICENSE', 'licenses/LIBJUICE-MPL-2.0.txt'),
                (args.openssl_license, 'licenses/OPENSSL-LICENSE.txt')]
    runtime += [(ROOT / name, name) for name in tracked if name.startswith('docs/')]
    missing = [member for path, member in runtime if not path.is_file()]
    if missing:
        raise RuntimeError('Missing runtime files: ' + ', '.join(missing))
    archives.append(archive('native-p2p-win64.zip', runtime, metadata))
(OUT / 'SHA256.txt').write_text(''.join(item['sha256'] + '  ' + item['name'] + '\n'
                                      for item in archives), encoding='utf-8')
print(json.dumps({'status': 'PASS', 'git_revision': revision, 'archives': archives}, indent=2))
