"""NativeP2P CI driver: pinned static OpenSSL, native build, and local tests."""
import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
OPENSSL_TAG = 'openssl-3.6.3'
OPENSSL_COMMIT = 'aae016bfd52fcad2bc9657c2c782cfdf73b1ed5f'
PLATFORMS = ('windows-x64', 'macos-arm64', 'macos-x64', 'linux-x64', 'linux-arm64')
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('phase', choices=('dependencies', 'configure', 'build', 'test'))
parser.add_argument('--platform', choices=PLATFORMS, required=True)
parser.add_argument('--build-dir', type=Path, default=ROOT / 'build-actions')
parser.add_argument('--dependency-dir', type=Path)
parser.add_argument('--openssl-root', type=Path, default=os.environ.get('OPENSSL_ROOT_DIR'))
parser.add_argument('--openssl-cli', type=Path, default=os.environ.get('OPENSSL_CLI'))
a = parser.parse_args()
a.build_dir = a.build_dir.resolve()
REPORTS = ROOT / 'reports' / 'ci'
REPORTS.mkdir(parents=True, exist_ok=True)
env = {key.upper() if os.name == 'nt' else key: value for key, value in os.environ.items()}
if a.platform.startswith('macos-'):
    env['MACOSX_DEPLOYMENT_TARGET'] = '12.0'


def run(arguments, log_name, cwd=ROOT, run_env=None):
    print('+ ' + ' '.join(map(str, arguments)), flush=True)
    with (REPORTS / log_name).open('ab') as log:
        process = subprocess.Popen(list(map(str, arguments)), cwd=cwd, env=run_env or env,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   stdin=subprocess.DEVNULL)
        for line in iter(process.stdout.readline, b''):
            log.write(line)
            sys.stdout.buffer.write(line)
            sys.stdout.buffer.flush()
        code = process.wait()
        if code:
            raise RuntimeError(f'Command returned {code}; see reports/ci/{log_name}')


def output(arguments, cwd=ROOT):
    with tempfile.TemporaryFile() as stream:
        subprocess.run(list(map(str, arguments)), cwd=cwd, env=env, stdout=stream, check=True)
        stream.seek(0)
        return stream.read().decode('utf-8').strip()


def host_check():
    if a.platform == 'windows-x64':
        if os.name != 'nt' or platform.machine().lower() not in ('amd64', 'x86_64'):
            raise RuntimeError('windows-x64 requires a native x64 Windows host')
    elif a.platform.startswith('macos-'):
        expected = 'arm64' if a.platform == 'macos-arm64' else 'x86_64'
        if sys.platform != 'darwin' or platform.machine() != expected:
            raise RuntimeError(f'{a.platform} requires a native {expected} macOS host')
    else:
        expected = 'aarch64' if a.platform == 'linux-arm64' else 'x86_64'
        if sys.platform != 'linux' or platform.machine() != expected:
            raise RuntimeError(f'{a.platform} requires a native {expected} Linux host')


def windows_visual_studio():
    program_files = env.get('PROGRAMFILES(X86)', r'C:\Program Files (x86)')
    vswhere = Path(program_files) / 'Microsoft Visual Studio/Installer/vswhere.exe'
    installation = output([vswhere, '-latest', '-products', '*', '-requires',
                           'Microsoft.VisualStudio.Component.VC.Tools.x86.x64',
                           '-property', 'installationPath'])
    vcvars = Path(installation) / 'VC/Auxiliary/Build/vcvars64.bat'
    if not vcvars.is_file():
        raise RuntimeError('A Visual Studio x64 C++ build environment is required')
    return vcvars


host_check()
if a.phase == 'dependencies':
    if a.dependency_dir is None:
        temporary = env.get('RUNNER_TEMP') or tempfile.gettempdir()
        a.dependency_dir = Path(temporary) / ('native-p2p-openssl-' + a.platform)
    dependency = a.dependency_dir.resolve()
    source, install = dependency / 'source', dependency / 'install'
    if source.exists() or install.exists():
        raise RuntimeError('Use a fresh dependency directory for the pinned OpenSSL build')
    dependency.mkdir(parents=True, exist_ok=True)
    run(['git', 'clone', '--depth', '1', '--branch', OPENSSL_TAG,
         'https://github.com/openssl/openssl.git', source], 'openssl-source.log')
    if output(['git', 'rev-parse', 'HEAD'], source) != OPENSSL_COMMIT:
        raise RuntimeError('The OpenSSL tag no longer matches the pinned source commit')
    perl = shutil.which('perl', path=env.get('PATH'))
    if os.name == 'nt':
        native_perl = Path(r'C:\Strawberry\perl\bin\perl.exe')
        if native_perl.is_file():
            perl = str(native_perl)
    if not perl:
        raise RuntimeError('Perl is required to build the pinned OpenSSL source')
    options = ['no-shared', 'no-tests', 'no-module', 'no-asm', 'no-makedepend',
               '--prefix=' + str(install), '--openssldir=' + str(install / 'ssl'), '--libdir=lib']
    if os.name == 'nt':
        if output([perl, '-V:osname']).find('MSWin32') == -1:
            raise RuntimeError('Use native Windows Perl, for example Strawberry Perl')
        vcvars = windows_visual_studio()
        command = dependency / 'build-openssl.cmd'
        lines = ['@echo off', 'setlocal', 'call "' + str(vcvars) + '" >nul',
                 'if errorlevel 1 exit /b 1', 'cd /d "' + str(source) + '"',
                 subprocess.list2cmdline([perl, 'Configure', 'VC-WIN64A', *options]),
                 'if errorlevel 1 exit /b 1', 'nmake /NOLOGO',
                 'if errorlevel 1 exit /b 1', 'nmake /NOLOGO install_sw install_ssldirs',
                 'if errorlevel 1 exit /b 1']
        command.write_bytes(('\r\n'.join(lines) + '\r\n').encode('utf-8'))
        run(['cmd.exe', '/d', '/c', str(command)], 'openssl-build.log', dependency)
    else:
        targets = {'macos-arm64': 'darwin64-arm64-cc', 'macos-x64': 'darwin64-x86_64-cc',
                   'linux-x64': 'linux-x86_64', 'linux-arm64': 'linux-aarch64'}
        run([perl, 'Configure', targets[a.platform], *options], 'openssl-configure.log', source)
        run(['make', '-j' + str(min(os.cpu_count() or 2, 4))], 'openssl-build.log', source)
        run(['make', 'install_sw', 'install_ssldirs'], 'openssl-install.log', source)
    license_file = install / 'share/licenses/openssl/LICENSE.txt'
    license_file.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source / 'LICENSE.txt', license_file)
    cli = install / 'bin' / ('openssl.exe' if os.name == 'nt' else 'openssl')
    run([cli, 'version', '-a'], 'openssl-version.log')
    record = {'project': 'OpenSSL', 'tag': OPENSSL_TAG, 'source_commit': OPENSSL_COMMIT,
              'target': a.platform, 'static_libraries': True, 'assembly': False,
              'macos_deployment_target': '12.0' if sys.platform == 'darwin' else None}
    (install / 'native-p2p-dependency.json').write_text(json.dumps(record, indent=2) + '\n', encoding='utf-8')
    variables = {'OPENSSL_ROOT_DIR': str(install), 'OPENSSL_CLI': str(cli),
                 'OPENSSL_LICENSE_FILE': str(license_file),
                 'NATIVEP2P_OPENSSL_RECORD': str(install / 'native-p2p-dependency.json')}
    github_env = env.get('GITHUB_ENV')
    if github_env:
        with open(github_env, 'a', encoding='utf-8') as stream:
            for name, value in variables.items():
                stream.write(name + '=' + value + '\n')
    print(json.dumps(variables, indent=2))
elif a.phase == 'configure':
    if a.openssl_root is None or not a.openssl_root.is_dir():
        raise RuntimeError('Set OPENSSL_ROOT_DIR or --openssl-root to the static OpenSSL prefix')
    command = ['cmake', '-S', ROOT, '-B', a.build_dir,
               '-DCMAKE_BUILD_TYPE=Release', '-DOPENSSL_ROOT_DIR=' + str(a.openssl_root.resolve()),
               '-DOPENSSL_USE_STATIC_LIBS=TRUE']
    if os.name == 'nt':
        command += ['-G', 'Visual Studio 17 2022', '-A', 'x64',
                    '-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded', '-DOPENSSL_MSVC_STATIC_RT=TRUE']
    else:
        command += ['-G', 'Ninja']
        if a.platform.startswith('macos-'):
            architecture = 'arm64' if a.platform == 'macos-arm64' else 'x86_64'
            command += ['-DCMAKE_OSX_ARCHITECTURES=' + architecture,
                        '-DCMAKE_OSX_DEPLOYMENT_TARGET=12.0']
    run(command, 'configure.log')
elif a.phase == 'build':
    run(['cmake', '--build', a.build_dir, '--config', 'Release', '--parallel', '3'], 'build.log')
else:
    if os.name == 'nt':
        test_tmp = REPORTS / 'test-tmp'
        test_tmp.mkdir(parents=True, exist_ok=True)
        env['TEMP'] = str(test_tmp)
        env['TMP'] = str(test_tmp)
    if a.openssl_cli is None or not a.openssl_cli.is_file():
        raise RuntimeError('Set OPENSSL_CLI or --openssl-cli for the integration certificate tests')
    run(['ctest', '--test-dir', a.build_dir, '-C', 'Release', '--output-on-failure',
         '--output-junit', REPORTS / 'ctest.xml'], 'ctest.log')
    run([sys.executable, ROOT / 'scripts/integration.py', '--bin', a.build_dir / 'bin',
         '--out', REPORTS / 'integration', '--openssl', a.openssl_cli], 'integration.log')
    run([sys.executable, ROOT / 'scripts/test_stun_probe.py', '--bin', a.build_dir / 'bin',
         '--out', REPORTS / 'stun-probe-tests.json'], 'stun-probe-tests.log')
    run([sys.executable, ROOT / 'scripts/test_manual_pair.py', '--bin', a.build_dir / 'bin',
         '--out', REPORTS / 'manual'], 'manual-pair-tests.log')
