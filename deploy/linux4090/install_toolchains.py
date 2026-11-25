"""Install the three bundled, hash-bound Linux proof toolchains locally."""
from pathlib import Path
import hashlib
import os
import subprocess
import zipfile

ROOT = Path(__file__).resolve().parents[2]
ARCHIVES = {
    'tamarin-prover-1.12.0-linux64-ubuntu.tar.gz': '201be06f469e47cff554df6ca93db8366fc2c69d70c61fcbd1370a1074b469c6',
    'Maude-3.2.1-linux.zip': '515fe65bc4b9c4fdb86b8323409deeb90f3114c2bd53d641f30205eb3eece6c1',
    'lean-4.33.0-linux.tar.zst': '4b3fb03c29a1e0a253fb1d11f9bae3725f19a0dc6fc09b3ea16d2c9df3349e2c',
}


def main():
    prefix = ROOT / '.local/server-deployment/tools/toolchains'
    prefix.mkdir(parents=True, exist_ok=True)
    complete = (prefix / '.complete').is_file()
    for name, expected in ARCHIVES.items():
        path = ROOT / '.local/deployment-toolchains' / name
        with path.open('rb') as stream:
            actual = hashlib.file_digest(stream, 'sha256').hexdigest()
        if actual != expected:
            raise ValueError('Toolchain archive hash mismatch: ' + name)
    tamarin = prefix / 'tamarin-1.12.0'
    maude = prefix / 'maude-3.2.1'
    if not complete or not (tamarin / 'tamarin-prover').is_file():
        tamarin.mkdir(exist_ok=True)
        subprocess.run(['tar', '-xzf', str(ROOT / '.local/deployment-toolchains' / next(iter(ARCHIVES))), '-C', str(tamarin)], check=True)
    if not complete or not (maude / 'Linux64/maude.linux64').is_file():
        maude.mkdir(exist_ok=True)
        with zipfile.ZipFile(ROOT / '.local/deployment-toolchains/Maude-3.2.1-linux.zip') as archive:
            for name in archive.namelist():
                if not (maude / name).resolve().is_relative_to(maude.resolve()):
                    raise ValueError('Unsafe Maude archive member')
            archive.extractall(maude)
    if not complete or not (prefix / 'lean-4.33.0-linux/bin/lake').is_file():
        subprocess.run(['tar', '--zstd', '-xf', str(ROOT / '.local/deployment-toolchains/lean-4.33.0-linux.tar.zst'), '-C', str(prefix)], check=True)
    commands = {'tamarin-prover': tamarin / 'tamarin-prover', 'maude': maude / 'Linux64/maude.linux64',
                'lake': prefix / 'lean-4.33.0-linux/bin/lake', 'lean': prefix / 'lean-4.33.0-linux/bin/lean'}
    bindir = prefix / 'bin'
    bindir.mkdir(exist_ok=True)
    for name, target in commands.items():
        target.chmod(target.stat().st_mode | 0o111)
        link = bindir / name
        if link.is_symlink():
            if link.resolve() != target.resolve():
                raise ValueError('Unexpected existing toolchain link: ' + str(link))
        elif link.exists():
            raise ValueError('Refusing to replace existing toolchain file: ' + str(link))
        else:
            link.symlink_to(target)
    for path in (maude / 'Linux64').glob('*.maude'):
        link = bindir / path.name
        if not link.exists():
            link.symlink_to(path)
    environment = dict(os.environ, PATH=str(bindir) + os.pathsep + os.environ.get('PATH', ''), GHCRTS='-N2')
    for command in ('maude', 'tamarin-prover', 'lake', 'lean'):
        subprocess.run([str(bindir / command), '--version'], check=True, env=environment)
    (prefix / '.complete').write_text('bundled archives verified; tool version commands passed\n', encoding='utf-8')


if __name__ == '__main__':
    main()
