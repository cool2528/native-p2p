"""Stage a relocatable static SDK and test its archived copy as a downstream project."""
from pathlib import Path
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import zipfile

from prepare_webrtc import check_source

ROOT = Path(__file__).resolve().parents[1]
WINDOWS = os.name == 'nt'


def run(*args):
    subprocess.run(list(map(str, args)), check=True)


def stage(dest, build, openssl, license_file, revision):
    check_source()
    build = build.resolve()
    openssl = openssl.resolve()
    cache = {}
    for line in (build / 'CMakeCache.txt').read_text(encoding='utf-8').splitlines():
        if '=' in line and not line.startswith(('#', '//')):
            key, value = line.split('=', 1)
            cache[key.split(':')[0]] = value
    if (not ROOT.samefile(cache['CMAKE_HOME_DIRECTORY']) or cache['NATIVEP2P_ENABLE_WEBRTC'] != 'ON'
            or cache['CMAKE_INSTALL_LIBDIR'] != 'lib' or cache['OPENSSL_USE_STATIC_LIBS'] not in ('ON', 'TRUE')
            or not (openssl / 'include').samefile(cache['OPENSSL_INCLUDE_DIR'])):
        raise RuntimeError('Configure this checkout with WebRTC, static OpenSSL and CMAKE_INSTALL_LIBDIR=lib')
    if WINDOWS and (cache['CMAKE_GENERATOR_PLATFORM'] != 'x64'
                    or cache.get('OPENSSL_MSVC_STATIC_RT') in ('ON', 'TRUE')):
        raise RuntimeError('The Windows desktop SDK requires x64 and the dynamic MSVC runtime')
    run('cmake', '--build', build, '--config', 'Release', '--parallel', '4',
        '--target', 'p2p_desktop_sdk', 'p2p_peer')
    run('cmake', '--install', build, '--config', 'Release', '--prefix', dest, '--component', 'Unspecified')

    manifest = (build / 'nativep2p-Release.txt').read_text(encoding='utf-8').splitlines()
    libraries = []
    for line in manifest:
        lib = Path(line).resolve(strict=True)
        if lib.suffix != ('.lib' if WINDOWS else '.a'):
            raise RuntimeError(f'Not a static library: {lib}')
        target = dest / 'lib' / lib.name
        if lib.is_relative_to(openssl):
            shutil.copy2(lib, target)
        elif not lib.is_relative_to(build) or not target.is_file():
            raise RuntimeError(f'Library missing from the install tree: {lib.name}')
        libraries.append(target.relative_to(dest).as_posix())
    shutil.copytree(openssl / 'include/openssl', dest / 'include/openssl')
    peer = 'bin/p2p_peer' + ('.exe' if WINDOWS else '')
    (dest / 'bin').mkdir(exist_ok=True)
    shutil.copy2(build / peer, dest / peer)

    notices = dest / 'native-notices'
    notices.mkdir()
    if not license_file:
        license_file = next((p for p in [openssl / 'share/openssl/copyright',
                                        openssl / 'share/licenses/openssl/LICENSE.txt'] if p.is_file()), None)
    if not license_file:
        raise RuntimeError('Pass the OpenSSL license using --openssl-license or OPENSSL_LICENSE_FILE')
    rtc = ROOT / 'build-deps/libdatachannel'
    for name, source in {
        'NativeP2P.txt': ROOT / 'LICENSE',
        'THIRD_PARTY_NOTICES.md': ROOT / 'THIRD_PARTY_NOTICES.md',
        'libjuice.txt': ROOT / 'third_party/libjuice/LICENSE',
        'ngtcp2.txt': ROOT / 'third_party/ngtcp2/COPYING',
        'libdatachannel.txt': rtc / 'LICENSE',
        'usrsctp.md': rtc / 'deps/usrsctp/LICENSE.md',
        'plog.txt': rtc / 'deps/plog/LICENSE',
        'OpenSSL.txt': license_file,
    }.items():
        shutil.copyfile(source, notices / name)
    (notices / 'SOURCE.txt').write_text(
        f'NativeP2P and modified libjuice: native-p2p-source.zip at revision {revision}\n'
        f'https://github.com/cool2528/native-p2p/tree/{revision}\n'
        'Modified libdatachannel files: share/sources/libdatachannel in the matching SDK archive.\n'
        'See THIRD_PARTY_NOTICES.md for upstream revisions, licenses and rebuild instructions.\n',
        encoding='utf-8')
    for name in ['include/rtc/configuration.hpp', 'src/impl/icetransport.hpp', 'src/impl/icetransport.cpp']:
        target = dest / 'share/sources/libdatachannel' / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(build / 'src/webrtc/rtc-src' / name, target)
    shutil.copytree(ROOT / 'examples/desktop_sdk', dest / 'examples/desktop_sdk')
    system = {'win32': 'windows', 'linux': 'linux', 'darwin': 'macos'}[sys.platform]
    arch = {'amd64': 'x64', 'x86_64': 'x64', 'arm64': 'arm64', 'aarch64': 'arm64'}[platform.machine().lower()]
    return dict(version=cache['CMAKE_PROJECT_VERSION'], platform=f'{system}-{arch}',
                libraries=libraries, peer=peer)


def verify(archive, sdk):
    with tempfile.TemporaryDirectory(prefix='np2p-check-', dir=archive.parent) as temp:
        prefix = Path(temp) / 'installed sdk'
        build = Path(temp) / 'build'
        with zipfile.ZipFile(archive) as package:
            package.extractall(prefix)
        peer = prefix / sdk['peer']
        peer.chmod(0o755)
        version = subprocess.check_output([peer, '--version'], text=True).split()[:2]
        if version != ['NativeP2P', sdk['version']]:
            raise RuntimeError(f'Unexpected CLI version: {version}')
        options = ['-G', 'Visual Studio 17 2022', '-A', 'x64', '-DOPENSSL_MSVC_STATIC_RT=OFF'] if WINDOWS else []
        if sys.platform == 'darwin':
            options.append('-DCMAKE_OSX_DEPLOYMENT_TARGET=12.0')
        run('cmake', '-S', prefix / 'examples/desktop_sdk', '-B', build, '-DCMAKE_BUILD_TYPE=Release',
            f'-DCMAKE_PREFIX_PATH={prefix}', f'-DOPENSSL_ROOT_DIR={prefix}', '-DOPENSSL_USE_STATIC_LIBS=ON',
            *options)
        run('cmake', '--build', build, '--config', 'Release')
        run('ctest', '--test-dir', build, '-C', 'Release', '--output-on-failure', '--no-tests=error')
