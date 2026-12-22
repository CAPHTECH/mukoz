#!/usr/bin/env python3
"""Let `xiryu conformance` drive the checked_inc machine code through `mukoz check`.

Each request is one call of the routine, run as a one-case Mukoz check. Its contract is the one in
examples/checked_inc plus a claim that is always false (`observe`): Mukoz reports the observed state
only with a violation. The state between calls is kept here and passed to the next check.

A violated machine or contract claim, or a case Mukoz could not decide, is answered as `error`,
which xiryu reports as IMPLEMENTATION_ERROR. With --model-only, violations of the contract's own
claims go to stderr and only the model judges the state. Machine claims still stop the run.
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = ROOT / 'examples/checked_inc'
PROTOCOL = 'xiryu-stdio/v1'
START = 2**64 - 4  # obs.toml reads the counter relative to this value
CALLS = {'add1': 1, 'add2': 2}  # action of counter.xry -> argument n
OBSERVE = 'counter.checked_inc/observe'

SUITE = '''schema = "mukoz.suite/1"
id = "xiryu_bridge.step"
contract = "contract.toml"
binding = {binding}

[artifact]
path = {artifact}

[regressions]
include = false

[generate]
seed = "1"
boundary = "none"
random_cases = 1

[generate.vars.count]
expr = "bv64({count})"

[generate.vars.n]
expr = "bv64({n})"
'''


class StepError(Exception):
    pass


class Routine:
    def __init__(self, args, work):
        self.args, self.work = args, work
        contract = (EXAMPLE / 'contract.toml').read_text()
        contract += '\n[[ensures]]\nid = "observe"\nexpr = "result.status != result.status"\n'
        (work / 'contract.toml').write_text(contract)

    def call(self, count, n):
        """Run one call. Returns (status, counter after the call)."""
        suite = self.work / 'suite.toml'
        suite.write_text(SUITE.format(
            binding=json.dumps(str(EXAMPLE / f'binding.{self.args.isa}.toml')),
            artifact=json.dumps(str(self.args.artifact.resolve())), count=count, n=n))
        p = subprocess.run([str(self.args.mukoz.resolve()), 'check', str(suite), '--store', str(self.work / 'store')],
                           capture_output=True, text=True)
        try:
            result = json.loads(p.stdout)
        except ValueError:
            raise StepError(f'mukoz exit {p.returncode}: {p.stderr[-200:]}') from None
        if not result['ok']:
            raise StepError(f'mukoz: {result["errors"]}')
        data = result['data']
        scope = data['assessment']['scope']
        if (scope['cases_planned'], scope['cases_completed']) != (1, 1):
            raise StepError(f'expected one completed case: {data["assessment"]["reasons"]}')
        failed = {c['property']: c['evaluation'] for c in data['claims']
                  if c['property'] != OBSERVE and c['evaluation'] != 'SATISFIED_IN_SCOPE'}
        if failed:
            contract_only = all(p.startswith('counter.checked_inc/') and e == 'VIOLATED' for p, e in failed.items())
            if not (self.args.model_only and contract_only):
                raise StepError(f'mukoz claims: {failed}')
            print(f'count={count} n={n}: {failed}', file=sys.stderr)
        finding = next((f for f in data['findings'] if f['property'] == OBSERVE), None)
        if finding is None:
            raise StepError('mukoz reported no observation')
        # Fail if the check did not run the requested call.
        if [int(finding['inputs'][k], 16) for k in ('before.count', 'input.n')] != [count, n]:
            raise StepError(f'unexpected inputs: {finding["inputs"]}')
        seen = finding['observed']
        return int(seen['result.status'], 16), int.from_bytes(bytes.fromhex(seen['after.count']['hex']), 'little')


def serve(routine):
    count = START
    for line in sys.stdin:
        request = json.loads(line)
        op = request['op']
        if op == 'handshake':
            unknown = [a['name'] for a in request['actions'] if a['name'] not in CALLS]
            if request['protocol'] != PROTOCOL or unknown:
                sys.exit(f'cannot drive {request["protocol"]} with actions {unknown}')
            answer = {'protocol': PROTOCOL}
        elif op == 'reset':
            count = START
            answer = {'state': {'count': count}}
        elif op == 'step':
            try:
                status, count = routine.call(count, CALLS[request['action']])
                answer = {'outcome': 'applied' if status == 0 else 'rejected', 'state': {'count': count}}
            except StepError as e:
                answer = {'outcome': 'error', 'detail': str(e)[:500]}
        else:
            sys.exit(f'unsupported request: {op}')
        print(json.dumps(answer), flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('artifact', type=Path)
    p.add_argument('--isa', choices=['x86_64', 'aarch64'], default='x86_64')
    p.add_argument('--mukoz', type=Path, default=Path(os.environ.get('MUKOZ_BIN', ROOT / 'target/release/mukoz')))
    p.add_argument('--model-only', action='store_true')
    args = p.parse_args()
    with tempfile.TemporaryDirectory(prefix='mukoz-xiryu-') as work:
        serve(Routine(args, Path(work)))


if __name__ == '__main__':
    main()
