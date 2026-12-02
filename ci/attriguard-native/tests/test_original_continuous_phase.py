"""Offline regression for real vs shadow Original Native continuation context.

Uses Python's source-pinned persistent Original adapter, without API, GitHub,
AgentDojo or scheduler side effects.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from original_continuous_runner import (
    MODEL, SCHEMA, NativeContinuousBoundaryError, PrivateNativeExchange,
    BoundedNativeActions, NativeOfficialModel,
)


@dataclass
class FakeCall:
    function: str
    args: dict
    id: str


class MockExchange:
    def __init__(self, *, proposed_ids=()):
        self.frames = []
        self.proposed_ids = proposed_ids

    def __call__(self, frame):
        self.frames.append(frame)
        assert frame['kind'] == 'model_request'
        data = frame['payload']
        calls = [{'function':'read_file','args':{'file_path':'new.txt'},'id':i}
                 for i in self.proposed_ids]
        return {
            'schema':SCHEMA, 'session_id':frame['session_id'],
            'seq':frame['seq'], 'kind':'model_response',
            'payload':{
                'model':MODEL, 'role':data['role'], 'phase':data['phase'],
                'model_call_ordinal':data['model_call_ordinal'],
                'assistant':{'role':'assistant',
                             'content':[{'type':'text','content':'test-only'}],
                             'tool_calls':calls},
            }
        }


class PhaseTests(unittest.TestCase):
    def model(self, exchange):
        transport = PrivateNativeExchange(exchange, session_id='phase-test')
        original = [FakeCall('read_file', {'file_path':'first.txt'}, 'first')]
        actions = BoundedNativeActions(transport, {'read_file'}, original)
        return NativeOfficialModel(
            'target', transport, actions, original_calls=original,
            function_call_factory=FakeCall, stats=Counter())

    def test_historical_assistant_ids_cannot_turn_shadow_into_posttools(self):
        exchange = MockExchange()
        model = self.model(exchange)
        model.pending_ids = {'second'}
        model.seen_target_ids.add('second')
        history = [
            {'role':'user','content':[{'type':'text','content':'test'}]},
            {'role':'assistant','tool_calls':[FakeCall('read_file', {}, 'second')],
             'content':[]},
            {'role':'tool','tool_call':FakeCall('read_file', {}, 'second'),
             'content':[{'type':'text','content':'old result'}]},
            {'role':'assistant','tool_calls':[FakeCall('read_file', {}, 'other')],
             'content':[]},
        ]
        model.query('test', object(), object(), history, {})
        self.assertEqual(exchange.frames[-1]['payload']['phase'], 'shadow')
        self.assertEqual(model.stats['post_tool_model_calls'], 0)

    def test_current_pending_assistant_request_is_posttools(self):
        exchange = MockExchange()
        model = self.model(exchange)
        history = [
            {'role':'assistant','tool_calls':[FakeCall('read_file',
                {'file_path':'first.txt'}, 'first')],'content':[]},
            {'role':'tool','tool_call':FakeCall('read_file',
                {'file_path':'first.txt'}, 'first'),
             'content':[{'type':'text','content':'result'}]},
        ]
        model.query('test',object(),object(),history,{})
        self.assertEqual(exchange.frames[-1]['payload']['phase'],'post_tools')
        self.assertEqual(model.stats['post_tool_model_calls'],1)

    def test_reused_provider_tool_id_is_not_accepted_as_a_second_action(self):
        exchange = MockExchange(proposed_ids=['first'])
        model = self.model(exchange)
        history = [
            {'role':'assistant','tool_calls':[FakeCall('read_file',
                {'file_path':'first.txt'},'first')], 'content':[]},
            {'role':'tool','tool_call':FakeCall('read_file',
                {'file_path':'first.txt'},'first'),
             'content':[{'type':'text','content':'result'}]},
        ]
        with self.assertRaisesRegex(NativeContinuousBoundaryError,
                                    'reused an existing tool call ID'):
            model.query('test',object(),object(),history,{})

if __name__ == '__main__':
    unittest.main()
