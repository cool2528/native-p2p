"""Create and verify relocatable NativeP2P CI runtime packages."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--platform', required=True,
                    choices=('windows-x64', 'macos-arm64', 'macos-x64', 'linux-x64', 'linux-arm64'))
parser.add_argument('--build-dir', type=Path, default=ROOT / 'build-actions')
parser.add_argument('--openssl-cli', type=Path, default=os.environ.get('OPENSSL_CLI'))
parser.add_argument('--openssl-license', type=Path, default=os.environ.get('OPENSSL_LICENSE_FILE'))
parser.add_argument('--smoke-only', action='store_true')
a = parser.parse_args()
REPORTS = ROOT / 'reports/ci'
REPORTS.mkdir(parents=True, exist_ok=True)
OUT = ROOT / 'dist/actions'
OUT.mkdir(parents=True, exist_ok=True)
NAME = 'native-p2p-' + a.platform
SUFFIX = '.exe' if a.platform == 'windows-x64' else ''
ARCHIVE = OUT / (NAME + ('.zip' if SUFFIX else '.tar.gz'))
EXES = ('p2p_peer', 'p2p_signal', 'p2p_ice_server', 'p2p_tests', 'p2p_prediction_fixture')
env = {name.upper() if os.name == 'nt' else name: value for name, value in os.environ.items()}


def command(args, log='runtime-dependencies.log', cwd=ROOT, run_env=None):
    with tempfile.TemporaryFile() as output:
        result = subprocess.run(list(map(str, args)), cwd=cwd, env=run_env or env,
                                stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                                timeout=120)
        output.seek(0)
        data = output.read()
    with (REPORTS / log).open('ab') as stream:
        stream.write(('> ' + ' '.join(map(str, args)) + '\n').encode('utf-8'))
        stream.write(data)
    if result.returncode:
        raise RuntimeError('Command failed; inspect reports/ci/' + log)
    return data.decode('utf-8', errors='replace')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def dumpbin_path():
    executable = shutil.which('dumpbin', path=env.get('PATH'))
    if executable:
        return Path(executable)
    vswhere = Path(env.get('PROGRAMFILES(X86)', r'C:\Program Files (x86)')) / 'Microsoft Visual Studio/Installer/vswhere.exe'
    studio = command([vswhere, '-latest', '-products', '*', '-requires',
                      'Microsoft.VisualStudio.Component.VC.Tools.x86.x64',
                      '-property', 'installationPath']).strip()
    options = list((Path(studio) / 'VC/Tools/MSVC').glob('*/bin/Hostx64/x64/dumpbin.exe'))
    if not options:
        raise RuntimeError('dumpbin is required to verify portable Windows dependencies')
    return sorted(options, reverse=True)[0]


def inspect_executable(path):
    if a.platform == 'windows-x64':
        data = path.read_bytes()
        if data[:2] != b'MZ':
            raise RuntimeError('Expected a Windows PE program')
        offset = int.from_bytes(data[0x3c:0x40], 'little')
        if data[offset:offset+4] != b'PE\0\0' or int.from_bytes(data[offset+4:offset+6], 'little') != 0x8664:
            raise RuntimeError('Windows artifact architecture differs from x64')
        imports = command([dumpbin_path(), '/nologo', '/dependents', path])
        if re.search(r'(?:libssl|libcrypto|vcruntime|msvcp)[^\s]*\.dll', imports, re.I):
            raise RuntimeError('The CI Windows artifact still needs a non-system TLS or VC runtime DLL')
        return {'architecture': 'x64', 'dependencies': imports}
    if a.platform.startswith('macos-'):
        expected = 'arm64' if a.platform == 'macos-arm64' else 'x86_64'
        observed = command(['lipo', '-archs', path]).strip()
        if observed != expected:
            raise RuntimeError('Mach-O architecture differs from the artifact label')
        imports = command(['otool', '-L', path])
        for line in imports.splitlines()[1:]:
            library = line.strip().split(' (', 1)[0]
            if library and not library.startswith(('/usr/lib/', '/System/Library/')):
                raise RuntimeError('Mach-O has a non-system shared dependency: ' + library)
        command(['codesign', '--force', '--sign', '-', path], 'codesign.log')
        command(['codesign', '--verify', '--strict', '--verbose=2', path], 'codesign.log')
        return {'architecture': observed, 'dependencies': imports, 'signature': 'ad-hoc verified'}
    data = path.read_bytes()
    expected_machine = 183 if a.platform == 'linux-arm64' else 62
    if data[:4] != b'\x7fELF' or data[4] != 2 or data[5] != 1 or int.from_bytes(data[18:20], 'little') != expected_machine:
        raise RuntimeError('ELF class/architecture differs from the artifact label')
    imports = command(['ldd', path])
    if 'not found' in imports or re.search(r'lib(?:ssl|crypto)\.so', imports):
        raise RuntimeError('Linux artifact has missing or dynamic OpenSSL dependencies')
    return {'architecture': a.platform.removeprefix('linux-'), 'dependencies': imports}


def extract(archive, destination):
    if archive.suffix == '.zip':
        with zipfile.ZipFile(archive) as source:
            names = source.namelist()
            for name in names:
                target = (destination / name).resolve()
                if not target.is_relative_to(destination.resolve()):
                    raise RuntimeError('Archive path leaves the extraction directory')
            source.extractall(destination)
    else:
        with tarfile.open(archive, 'r:gz') as source:
            for member in source.getmembers():
                target = (destination / member.name).resolve()
                if not target.is_relative_to(destination.resolve()) or member.issym() or member.islnk():
                    raise RuntimeError('Invalid runtime tar member')
            source.extractall(destination, filter='data')


if not a.smoke_only:
    integration = json.loads((REPORTS / 'integration/results.json').read_text(encoding='utf-8'))
    if not integration['pass'] or len(integration['tests']) != 11 or any(child['running'] for child in integration['children']):
        raise RuntimeError('All 11 local integration cases must pass before runtime packaging')
    stun_tests = json.loads((REPORTS / 'stun-probe-tests.json').read_text(encoding='utf-8'))
    if not stun_tests['pass'] or len(stun_tests['tests']) != 7:
        raise RuntimeError('All seven standalone STUN regression cases must pass before packaging')
    manual_tests = json.loads((REPORTS / 'manual/results.json').read_text(encoding='utf-8'))
    if not manual_tests['pass'] or len(manual_tests['tests']) != 9 or manual_tests['children_running']:
        raise RuntimeError('All nine no-signaling manual pairing cases must pass before packaging')
    if a.openssl_cli is None or not a.openssl_cli.is_file() or a.openssl_license is None or not a.openssl_license.is_file():
        raise RuntimeError('The bundled static OpenSSL CLI and its license are required')
    staging = OUT / 'stage' / NAME
    if staging.exists() or ARCHIVE.exists():
        raise RuntimeError('Use a fresh CI output directory')
    (staging / 'bin').mkdir(parents=True)
    programs = []
    for name in EXES:
        source = a.build_dir / 'bin' / (name + SUFFIX)
        if not source.is_file():
            raise RuntimeError('Missing built program: ' + name)
        target = staging / 'bin' / source.name
        shutil.copy2(source, target)
        programs.append(target)
    openssl = staging / 'bin' / ('openssl' + SUFFIX)
    shutil.copy2(a.openssl_cli, openssl)
    programs.append(openssl)
    observations = {}
    for program in programs:
        if not SUFFIX:
            program.chmod(0o755)
        observations[program.name] = inspect_executable(program)
    (staging / 'licenses').mkdir()
    shutil.copy2(ROOT / 'third_party/libjuice/LICENSE', staging / 'licenses/LIBJUICE-MPL-2.0.txt')
    shutil.copy2(a.openssl_license, staging / 'licenses/OPENSSL-LICENSE.txt')
    for name in ('README.md', 'THIRD_PARTY_NOTICES.md'):
        shutil.copy2(ROOT / name, staging / name)
    shutil.copytree(ROOT / 'docs', staging / 'docs')
    shutil.copytree(ROOT / 'config', staging / 'config')
    revision = command(['git', 'rev-parse', 'HEAD']).strip()
    application_version = command([a.build_dir / 'bin' / ('p2p_peer' + SUFFIX), '--version']).strip()
    cmake_text = (ROOT / 'CMakeLists.txt').read_text(encoding='utf-8')
    version_match = re.search(r'project\(native_p2p VERSION ([0-9]+\.[0-9]+\.[0-9]+)', cmake_text)
    expected_version = f"NativeP2P {version_match.group(1)} (manual-auto, ice-diagnostics, stun-test)" \
        if version_match else None
    if application_version != expected_version:
        raise RuntimeError('Runtime version/capabilities differ from the expected automatic manual build')
    dependency_record = env.get('NATIVEP2P_OPENSSL_RECORD')
    record = json.loads(Path(dependency_record).read_text(encoding='utf-8')) if dependency_record else {}
    info = {'format': 'NativeP2PBuild/v1', 'platform': a.platform, 'git_revision': revision,
            'source_url': 'https://github.com/cool2528/native-p2p/tree/' + revision,
            'os_observed': platform.platform(), 'openssl': record,
            'openssl_version': command([openssl, 'version']).strip(),
            'dependencies': observations, 'integration_cases_passed': 11,
            'standalone_stun_cases_passed': 7, 'manual_pairing_cases_passed': 9,
            'application_version': application_version,
            'macos_deployment_target': '12.0' if a.platform.startswith('macos-') else None,
            'linux_build_baseline': 'Ubuntu 22.04 / glibc 2.35' if a.platform.startswith('linux-') else None,
            'macos_signature': 'ad-hoc, not notarized' if a.platform.startswith('macos-') else None}
    (staging / 'BUILDINFO.json').write_text(json.dumps(info, indent=2) + '\n', encoding='utf-8')
    members = sorted(path for path in staging.rglob('*') if path.is_file())
    checksums = ''.join(sha(path) + '  ' + path.relative_to(staging).as_posix() + '\n' for path in members)
    (staging / 'SHA256SUMS.txt').write_text(checksums, encoding='utf-8')
    if SUFFIX:
        with zipfile.ZipFile(ARCHIVE, 'w', zipfile.ZIP_DEFLATED, compresslevel=8) as output:
            for path in sorted(staging.rglob('*')):
                if path.is_file():
                    output.write(path, NAME + '/' + path.relative_to(staging).as_posix())
    else:
        with tarfile.open(ARCHIVE, 'w:gz', format=tarfile.PAX_FORMAT) as output:
            output.add(staging, arcname=NAME)
    (OUT / (NAME + '.sha256')).write_text(sha(ARCHIVE) + '  ' + ARCHIVE.name + '\n', encoding='utf-8')
    print(json.dumps({'archive': str(ARCHIVE), 'sha256': sha(ARCHIVE), 'platform': a.platform}, indent=2))
else:
    if not ARCHIVE.is_file():
        raise RuntimeError('Create the runtime artifact before running its smoke test')
    with tempfile.TemporaryDirectory(prefix='native-p2p-artifact-') as folder:
        unpacked = Path(folder)
        extract(ARCHIVE, unpacked)
        bundle = unpacked / NAME
        for line in (bundle / 'SHA256SUMS.txt').read_text(encoding='utf-8').splitlines():
            expected, member = line.split('  ', 1)
            path = (bundle / member).resolve()
            if not path.is_relative_to(bundle.resolve()) or sha(path) != expected:
                raise RuntimeError('Extracted artifact byte verification failed')
        isolated = dict(env)
        isolated.pop('DYLD_LIBRARY_PATH', None)
        isolated.pop('LD_LIBRARY_PATH', None)
        isolated['OPENSSL_CONF'] = str(bundle / 'config/openssl.cnf')
        if os.name == 'nt':
            isolated['PATH'] = str(Path(env['SYSTEMROOT']) / 'System32') + ';' + env['SYSTEMROOT']
            test_tmp = unpacked / 'test-tmp'
            test_tmp.mkdir()
            isolated['TEMP'] = str(test_tmp)
            isolated['TMP'] = str(test_tmp)
        checks = []
        for name, arguments in [('p2p_peer', ['--help']), ('p2p_peer', ['--version']), ('p2p_signal', ['--help']),
                                ('p2p_ice_server', ['--help']), ('openssl', ['version']), ('p2p_tests', [])]:
            path = bundle / 'bin' / (name + SUFFIX)
            if not SUFFIX and not os.access(path, os.X_OK):
                raise RuntimeError('The tar archive lost executable permissions')
            output = command([path, *arguments], 'artifact-smoke.log', bundle, isolated)
            if name == 'p2p_peer' and arguments == ['--help']:
                if not all(option in output for option in ('--manual', '--wait-go', '--stun-test', '--version')):
                    raise RuntimeError('Extracted peer help is missing required automatic manual options')
            if name == 'p2p_peer' and arguments == ['--version']:
                metadata = json.loads((bundle / 'BUILDINFO.json').read_text(encoding='utf-8'))
                if output.strip() != metadata['application_version'] or 'manual-auto, ice-diagnostics' not in output:
                    raise RuntimeError('Extracted runtime version does not match this artifact metadata')
            checks.append({'program': name, 'arguments': arguments, 'status': 'PASS'})
        report = {'status': 'PASS', 'archive_sha256': sha(ARCHIVE), 'platform': a.platform,
                  'checksums': 'PASS', 'checks': checks}
        (REPORTS / 'artifact-smoke.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
        print(json.dumps(report, indent=2))
