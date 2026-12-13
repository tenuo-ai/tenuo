"""Local release smoke: python3 scripts/test_binary_packaging.py /path/to/cargo-binstall.

Build the release CLI first with `cargo build --release --bin tenuo --features cli`
from tenuo-core. No registry publication or install into the user's Cargo home.
"""
import functools
import http.server
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(*args, **kwargs):
    result = subprocess.run(args, text=True, check=False, capture_output=True, **kwargs)
    if result.returncode:
        raise RuntimeError(f"{args}:\n{result.stdout}\n{result.stderr}")
    return result


def check_backfill(tmp):
    # Exercise the exact workflow shell against real Cargo metadata from minimal
    # current and historical manifests, recording builds instead of compiling.
    workflow = (ROOT / '.github/workflows/authorizer-binaries.yml').read_text()
    step = workflow.split('      - name: Build tenuo-authorizer and tenuo CLI\n', 1)[1]
    script = step.split('        run: |\n', 1)[1].split('\n      - name:', 1)[0]
    script = '\n'.join(line[10:] for line in script.splitlines())
    wrapper = tmp / 'tools'
    wrapper.mkdir()
    cargo = shutil.which('cargo')
    (wrapper / 'cargo').write_text(
        '#!/bin/sh\nif [ "$1" = metadata ]; then\n'
        '  exec "$REAL_CARGO" "$@"\nfi\nprintf "%s\\n" "$*" >> "$BUILD_LOG"\n'
    )
    (wrapper / 'cargo').chmod(0o755)
    for modern in (False, True):
        package = tmp / ('current' if modern else 'historical')
        (package / 'src').mkdir(parents=True)
        (package / 'src/lib.rs').write_text('')
        (package / 'Cargo.toml').write_text(
            '[package]\nname="tenuo"\nversion="0.1.0"\nedition="2021"\n'
            '[features]\ncontrol-plane=[]\ndata-plane=[]\nserver=[]\n'
            + ('cli=[]\n' if modern else '')
        )
        log = package / 'build.log'
        env = dict(os.environ, PATH=str(wrapper) + os.pathsep + os.environ['PATH'],
                   REAL_CARGO=cargo, BUILD_LOG=str(log))
        run('bash', '-e', '-c', script, cwd=package, env=env)
        assert log.read_text().splitlines() == [
            'build --release --bin tenuo-authorizer --features data-plane,server --locked',
            'build --release --bin tenuo --features control-plane,data-plane'
            + (',cli' if modern else '') + ' --locked',
        ], log.read_text()


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def copyfile(self, source, outputfile):
        try:
            super().copyfile(source, outputfile)
        except (BrokenPipeError, ConnectionResetError):
            pass  # Installer probes may close the response before downloading.


def check_install(tmp, binstall):
    cli = ROOT / 'tenuo-core/target/release/tenuo'
    assert cli.is_file(), 'Build the release CLI first (see module docstring)'
    with tarfile.open(tmp / 'cli.tar.gz', 'w:gz') as archive:
        archive.add(cli, arcname='tenuo')
    server = http.server.ThreadingHTTPServer(
        ('127.0.0.1', 0), functools.partial(QuietHandler, directory=str(tmp)))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        args = [str(binstall), 'tenuo', '--no-confirm', '--no-track',
                '--strategies', 'crate-meta-data', '--disable-telemetry',
                '--pkg-url', f'http://127.0.0.1:{server.server_port}/cli.tar.gz',
                '--pkg-fmt', 'tgz', '--allow-insecure-http']
        installed = tmp / 'installed'
        installed.mkdir()
        run(*args, '--manifest-path', str(ROOT / 'tenuo-core'),
            '--install-path', str(installed))
        assert sorted(p.name for p in installed.iterdir()) == ['tenuo']
        assert 'tenuo' in run(str(installed / 'tenuo'), '--help').stdout.lower()

        # Reintroduce the original manifest bug: the same archive must fail when
        # the absent generator is mandatory. This also forbids compile fallback.
        broken = tmp / 'ungated'
        (broken / 'src/bin').mkdir(parents=True)
        manifest = (ROOT / 'tenuo-core/Cargo.toml').read_text()
        manifest = manifest.replace('required-features = ["test-vectors"]\n', '')
        (broken / 'Cargo.toml').write_text(manifest)
        (broken / 'src/bin/generate_test_vectors.rs').write_text('fn main() {}')
        failed_dir = tmp / 'failed-install'
        failed_dir.mkdir()
        result = subprocess.run(args + ['--manifest-path', str(broken),
                                '--install-path', str(failed_dir)], text=True,
                                capture_output=True, check=False)
        assert result.returncode != 0, 'Ungated generator unexpectedly installed'
        assert 'generate_test_vectors' in result.stdout + result.stderr, result.stdout + result.stderr
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='tenuo-binary-smoke-') as directory:
        temp = Path(directory)
        check_backfill(temp)
        check_install(temp, Path(sys.argv[1]).resolve())
    print('PASS: current/historical feature selection, archive install, missing-generator rejection')
