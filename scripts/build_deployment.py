"""Build the runtime and its read-only source clone from one committed snapshot."""

import argparse
from pathlib import Path
import subprocess
import tempfile


def build(image):
    root = Path(__file__).resolve().parents[1]

    def git(*args):
        return subprocess.check_output(['git', *args], cwd=root, text=True).strip()

    head = git('rev-parse', 'HEAD')
    if git('rev-parse', '--is-shallow-repository') != 'false':
        raise ValueError('Fetch the full deployment history before building')
    with tempfile.TemporaryDirectory() as scratch:
        context = Path(scratch)
        bundle = context / '.maple-source.bundle'
        tags = git('for-each-ref', '--merged', head, '--format=%(refname)', 'refs/tags').splitlines()
        git('bundle', 'create', str(bundle), 'HEAD', *tags)
        # Isolate the build from untracked files, local edits and Git configuration.
        subprocess.run(['git', 'clone', '--quiet', '--no-checkout', str(bundle),
                        str(context / 'build')], check=True)
        checkout = context / 'build'
        subprocess.run(['git', '-C', str(checkout), '-c', 'core.autocrlf=false',
                        'checkout', '--quiet', '--detach', head], check=True)
        bundle.rename(checkout / bundle.name)
        common = ['docker', 'build', '--build-arg', 'MAPLE_REVISION=' + head]
        iid = context / 'sandbox.id'
        subprocess.run([*common, '--target', 'sandbox', '--tag', 'maple-sandbox:' + head,
                        '--iidfile', str(iid), str(checkout)], check=True)
        sandbox = iid.read_text().strip()
        subprocess.run([*common, '--target', 'deployment', '--tag', image,
                        '--build-arg', 'MAPLE_SANDBOX_IMAGE=' + sandbox, str(checkout)], check=True)
        print('Sandbox image:', sandbox)
        return sandbox


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image')
    build(parser.parse_args().image)
