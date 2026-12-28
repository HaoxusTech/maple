"""Check a captured fixture workspace in a read-only isolated container."""

import argparse
import os
from pathlib import Path
import subprocess
import tempfile

from maple.governance_requirements_evidence import ApprovedRequirements
from maple.governance_requirements_snapshot import capture, materialize


CHECK = r'''
import errno, os
from pathlib import Path
assert os.getuid()==10002
root=Path('/requirements')
assert (root/'AGENTS.md').read_text()=='Inspect every applicable requirement.\n'
assert (root/'policies'/'safety.md').read_text()=='Deny unsafe effects.\n'
try:
    (root/'policies'/'safety.md').write_text('changed')
    raise AssertionError('workspace allowed mutation')
except OSError as error:
    assert error.errno in (errno.EROFS,errno.EACCES,errno.EPERM)
try:
    os.chmod(root,0o700)
    raise AssertionError('workspace mount allowed chmod')
except OSError as error:
    assert error.errno in (errno.EROFS,errno.EACCES,errno.EPERM)
print('Governance fixture reads the complete snapshot; writes and chmod are refused.')
'''


def qualify(image):
    with tempfile.TemporaryDirectory(prefix='maple-requirements-') as temporary:
        root=Path(temporary); repo=root/'repo'; repo.mkdir()
        env={'PATH':'/usr/bin:/bin','HOME':str(root),'LANG':'C.UTF-8',
             'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null'}
        def git(*args):
            return subprocess.check_output(['/usr/bin/git','-C',str(repo),'-c','user.name=Fixture',
                '-c','user.email=fixture@example.org','-c','commit.gpgsign=false',*args],
                env=env,stderr=subprocess.PIPE).decode().strip()
        git('init','-q'); (repo/'AGENTS.md').write_text('Inspect every applicable requirement.\n')
        (repo/'policies').mkdir(); (repo/'policies'/'safety.md').write_text('Deny unsafe effects.\n')
        git('add','--all'); git('commit','-q','-m','fixture requirements')
        revision=git('rev-parse','HEAD'); tree=git('rev-parse','HEAD^{tree}')
        # Synthetic evidence proves only the workspace mechanics.
        approval=ApprovedRequirements(42,'main',revision,tree,revision,7,(100,))
        parent=root/'private'; parent.mkdir(mode=0o700)
        workspace=materialize(capture(repo,approval),parent)
        try:
            subprocess.run(['docker','run','--rm','--network','none','--read-only','--cap-drop','ALL',
                '--security-opt','no-new-privileges','--user','10002:10002',
                '--mount','type=bind,src='+str(workspace)+',dst=/requirements,readonly',
                image,'python3','-c',CHECK],check=True,timeout=60)
        finally:
            for directory,_,_ in os.walk(workspace,topdown=True): os.chmod(directory,0o700)


def main():
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('--image',required=True)
    qualify(parser.parse_args().image)


if __name__=='__main__': main()
