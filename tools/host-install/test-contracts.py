#!/usr/bin/env python3
"""Focused contracts for the installed generation-aware supervisor."""
import pathlib
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / 'lib'))
from fireactions_runtime.supervisor import Supervisor


class Backend:
    def __init__(self): self.calls = []
    def nft(self, rules): self.calls.append(rules)


class Contracts(unittest.TestCase):
    def test_fence_withdraws_all_three_timed_grants(self):
        net = Backend()
        s = Supervisor({}, net)
        s.known = {'a': {'generation': 'a'}, 'b': {'generation': 'b'}}
        s.fence()
        self.assertTrue(s.failed)
        self.assertEqual(s.terminal, {'a', 'b'})
        self.assertEqual(net.calls, ['flush set inet fireactions_runtime ingress\n'
                                    'flush set inet fireactions_runtime egress\n'
                                    'flush set inet fireactions_runtime replies\n'])

    def test_nft_failure_remains_terminal_and_propagates(self):
        net = Backend()
        s = Supervisor({}, net)
        s.known = {'a': {'generation': 'a'}}
        with patch.object(net, 'nft', side_effect=TimeoutError):
            with self.assertRaises(TimeoutError): s.fence()
        self.assertTrue(s.failed)
        self.assertEqual(s.terminal, {'a'})
        with self.assertRaisesRegex(ValueError, 'scheduling permit expired'): s.tick()

    def test_scheduling_gap_is_not_renewal(self):
        s = Supervisor({}, Backend())
        with patch('fireactions_runtime.supervisor.now', return_value=s.last_cycle + 2):
            with self.assertRaisesRegex(ValueError, 'scheduling permit expired'): s.tick()
        self.assertEqual(s.net.calls, [])


if __name__ == '__main__': unittest.main()
