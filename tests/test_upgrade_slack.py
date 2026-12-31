"""Host-side cutover checks, independent of Slack and Docker."""
import json
import sys
import unittest
from unittest.mock import patch

if sys.platform == 'linux':
    from scripts import upgrade_slack


@unittest.skipUnless(sys.platform == 'linux', 'Linux Docker host')
class UpgradeTest(unittest.TestCase):
    def test_only_matching_runtime_may_replace_old_single_image(self):
        def container(image, sandbox=None):
            labels = {"org.opencontainers.image.revision": image}
            if sandbox:
                labels["maple.sandbox-image"] = sandbox
            return dict(Image=image, State=dict(Running=False, Status="created"),
                        HostConfig=dict(AutoRemove=False, Privileged=False), Mounts=[],
                        Config=dict(Labels=labels, Env=["MAPLE_REVISION=" + image],
                                    Cmd=["--sandbox-image", sandbox or image],
                                    User="maple", Entrypoint=None, WorkingDir="/opt/maple"))

        old, new = container("old"), container("new", "runtime")
        with patch.object(upgrade_slack, "docker", side_effect=["sandbox new", "new", "ok"]):
            upgrade_slack.prepare(old, new, {"target": "new"})
        with patch.object(upgrade_slack, "docker", return_value="sandbox old"):
            with self.assertRaisesRegex(ValueError, "Wrong Sandbox"):
                upgrade_slack.prepare(old, new, {"target": "new"})
        new["Config"]["Cmd"][-1] = "old"
        with self.assertRaisesRegex(ValueError, "pinned Sandbox"):
            upgrade_slack.prepare(old, new, {"target": "new"})

    def test_work_arriving_during_preflight_resumes_without_stopping_service(self):
        actions = []
        job = dict(status='pending', paused=False, idle=True, connected=True, selected=True,
                   event='event:E1', running='old', previous='old', target='new')

        def docker(command, *args):
            self.assertEqual(command, 'exec')
            action = args[-1]
            actions.append(action)
            if action == 'upgrade-check':
                if 'pause' in actions:
                    return json.dumps(dict(job, paused=True, idle=False))
                return json.dumps(job)
            if action == 'upgrade-verify':
                return json.dumps(dict(status='verified', running='old'))
            self.assertIn(action, ('pause', 'resume'))

        with (patch.object(upgrade_slack, 'docker', docker),
              patch.object(upgrade_slack, 'inspect', side_effect=[
                  {'Config':{'User':'10001'}, 'Id':'old'}, {'Id':'new'}, {'Id':'old'}]),
              patch.object(upgrade_slack, 'prepare')):
            self.assertEqual(upgrade_slack.update('live', 'candidate', '/pause.sock'),
                             'waiting for active work')
        self.assertEqual(actions, ['upgrade-check','upgrade-verify','pause','upgrade-check','resume'])

    def test_failed_rollback_verification_keeps_delivery_paused(self):
        actions = []
        job = dict(status='pending', paused=False, idle=True, connected=True, selected=True,
                   event='event:E1', running='old', previous='old', target='new')

        def inspect(name):
            return dict(Config={'User':'10001'}, Id='old' if name == 'live' else name,
                        Name='/live', State={'Running':False})

        def docker(command, *args):
            if command != 'exec':
                actions.append((command, args[-1]))
                return
            action = args[-1]
            actions.append(action)
            if action == 'upgrade-check':
                return json.dumps(dict(job, paused='pause' in actions))
            if action == 'upgrade-verify':
                if 'pause' in actions:
                    return json.dumps(dict(status='disconnected'))
                return json.dumps(dict(status='verified', running='old'))

        with (patch.object(upgrade_slack, 'docker', docker),
              patch.object(upgrade_slack, 'inspect', inspect),
              patch.object(upgrade_slack, 'prepare')):
            with self.assertRaisesRegex(RuntimeError, 'did not verify'):
                upgrade_slack.update('live', 'candidate', '/pause.sock')
        self.assertIn(('start','old'),actions)
        self.assertNotIn('resume',actions)
        self.assertNotIn('upgrade-finish',actions)

    def test_transient_failure_before_claim_retries_only_the_pending_result(self):
        import subprocess
        job = dict(status='pending', paused=False, connected=True, event='event:E1',
                   running='new', previous='old', target='new')
        actions = []

        def docker(command, *args):
            self.assertEqual(command, 'exec')
            action = args[-1]
            actions.append(action)
            if action == 'upgrade-check':
                return json.dumps(job)
            if action == 'upgrade-verify':
                return json.dumps(dict(status='verified', running='new'))
            self.assertEqual(action, 'upgrade-finish')
            if actions.count(action) == 1:
                raise subprocess.CalledProcessError(1,'docker')
            job['status'] = 'none'
            return json.dumps(dict(status='delivered'))

        with (patch.object(upgrade_slack, 'docker', docker),
              patch.object(upgrade_slack, 'inspect', return_value={'Config':{'User':'10001'}})):
            args = ('live', 'candidate', '/pause.sock')
            with self.assertRaises(subprocess.CalledProcessError):
                upgrade_slack.update(*args)
            self.assertEqual(upgrade_slack.update(*args),'delivered')
            self.assertEqual(upgrade_slack.update(*args),'no change')
        self.assertEqual(actions, ['upgrade-check','upgrade-verify','upgrade-finish']*2 + ['upgrade-check'])
