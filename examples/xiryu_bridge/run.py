#!/usr/bin/env python3
"""Run every layer of the example and compare each result with the expected one."""
import argparse
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--mukoz', type=Path, default=ROOT / 'target/release/mukoz')
    p.add_argument('--xiryu', default=os.environ.get('XIRYU_BIN') or shutil.which('xiryu'))
    a = p.parse_args()
    if not a.xiryu:
        sys.exit('xiryu not found: install it or set XIRYU_BIN')
    mukoz = str(a.mukoz.resolve())
    steps = []

    def step(name, cmd, code, find):
        steps.append((name, cmd, code, find))

    def run(job):
        name, cmd, code, find = job
        r = subprocess.run(cmd, capture_output=True, text=True)
        # Look at the output only after the expected exit code: an error may print no report.
        ok = r.returncode == code and (find(r.stdout) if callable(find) else find in r.stdout)
        return ok, name, code, r

    def spec(name):
        return str(HERE / name)

    step('requirements hold', [a.xiryu, 'check', spec('requirements.xry')], 0, 'Result: VERIFIED')
    step('design holds', [a.xiryu, 'check', spec('counter.xry')], 0, 'Result: VERIFIED')
    refine = [spec('requirements.xry'), spec('map.txt')]
    step('design refines requirements', [a.xiryu, 'refine', spec('counter.xry'), *refine], 0, 'REFINES')
    step('wrapping design is refused', [a.xiryu, 'refine', spec('counter_wrap.xry'), *refine], 1,
         'REFINEMENT VIOLATION: Step(wrap)')

    def conformance(isa, binary, *flags):
        driver = [sys.executable, spec('driver.py'), str(ROOT / f'fixtures/{isa}/{binary}.bin'),
                  '--isa', isa, '--mukoz', mukoz, *flags]
        return [a.xiryu, 'conformance', spec('counter.xry'), spec('obs.toml'), '--cmd', shlex.join(driver),
                '--episodes', '6', '--depth', '6', '--seed', '1', '--timeout', '60',
                '--require-enabled', '--require-action-coverage', '--json']

    def violation(reason):
        return lambda out: json.loads(out)['violation']['reason_code'] == reason

    with tempfile.TemporaryDirectory(prefix='mukoz-xiryu-run-') as store:
        for isa in ('x86_64', 'aarch64'):
            check = [mukoz, 'check', str(ROOT / f'examples/checked_inc/suite.{isa}.toml'), '--gate', '--store']
            mutant = 'checked_inc_mut_nocheck'
            step(f'{isa}: binary meets the contract', [*check, f'{store}/{isa}'], 0, 'ACCEPT_WITHIN_SCOPE')
            step(f'{isa}: mutant breaks the contract',
                 [*check, f'{store}/{isa}-mutant', '--artifact', str(ROOT / f'fixtures/{isa}/{mutant}.bin')], 11, 'ok_iff_no_overflow')
            step(f'{isa}: binary conforms to the design', conformance(isa, 'checked_inc'), 0,
                 lambda out: json.loads(out)['status'] == 'CONFORMS')
            step(f'{isa}: mutant stops at the contract', conformance(isa, mutant), 1, violation('IMPLEMENTATION_ERROR'))
            step(f'{isa}: mutant leaves the design', conformance(isa, mutant, '--model-only'), 1, violation('GUARD_FALSE'))
        problems = 0
        with ThreadPoolExecutor(4) as pool:
            for ok, name, code, r in pool.map(run, steps):
                problems += not ok
                print(f'{"ok  " if ok else "FAIL"} {name} (exit {r.returncode}, expected {code})', flush=True)
                if not ok:
                    print(r.stdout[-3000:], r.stderr[-3000:], sep='\n', file=sys.stderr)
    print(f'{problems} unexpected result(s)')
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
