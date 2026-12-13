import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'assets'))
from gc_rex.support import Budget, Cancelled, Unconfirmed


class BudgetTest(unittest.TestCase):
    def test_exit_before_cleanup(self):
        for cancel in (False, True):
            budget = Budget(3)
            children = []

            def expire(child, **kwargs):
                children.append(child)
                # Observe EOF without polling or reaping the leader.
                self.assertEqual(child.stdout.read(), b'done')
                time.sleep(0.06)
                if cancel:
                    budget.cancel()
                raise subprocess.TimeoutExpired(child.args, 0)

            with self.subTest(cancel=cancel), mock.patch.object(subprocess.Popen, 'communicate', expire):
                try:
                    with self.assertRaises(Cancelled if cancel else Unconfirmed):
                        budget.run(['/bin/sh', '-c', 'printf done'], limit=0.05)
                    self.assertFalse(budget.defer)
                    self.assertEqual(children[0].returncode, 0)
                finally:
                    children[0].wait()
                    children[0].stdout.close()

    def test_descendant_holding_pipe(self):
        with tempfile.TemporaryDirectory() as root:
            marker = Path(root) / 'survived'
            with self.assertRaises(Unconfirmed):
                Budget(3).run(['/bin/sh', '-c', '(sleep 0.4; touch "$1") & exit 0', 'sh', str(marker)], limit=0.2)
            time.sleep(0.5)
            self.assertFalse(marker.exists())

    def test_live_permission_error(self):
        budget = Budget(3)
        with mock.patch.object(os, 'killpg', side_effect=PermissionError), self.assertRaises(PermissionError):
            budget.run(['/bin/sleep', '0.5'], limit=0.1)
        self.assertFalse(budget.defer)

    def test_cleanup_preserves_original_permission_failure(self):
        first = PermissionError('signal denied')
        probe = PermissionError('probe denied')
        with subprocess.Popen(['/usr/bin/true'], start_new_session=True) as child:
            child.wait()
            with mock.patch.object(os, 'killpg', side_effect=[first, probe]), self.assertRaises(PermissionError) as failure:
                Budget._terminate(child)
            self.assertIs(failure.exception, first)
            self.assertIs(failure.exception.__cause__, probe)
