"""The former package helper must fail clearly without contacting a relay."""

from pathlib import Path
import subprocess
import sys
import unittest


class PackageInstallPolicyTest(unittest.TestCase):
    def test_former_apt_helper_reports_unsupported_before_any_socket_is_needed(self):
        helper=Path(__file__).resolve().parents[1]/'scripts'/'apt.py'
        result=subprocess.run([sys.executable,str(helper),'install','example'],
                              capture_output=True,text=True,timeout=10,check=False)
        self.assertEqual(result.returncode,1)
        self.assertIn('Package installation is not supported in the Maple sandbox.',result.stderr)
        self.assertIn('preinstalled in the worker image',result.stderr)


if __name__=='__main__': unittest.main()
