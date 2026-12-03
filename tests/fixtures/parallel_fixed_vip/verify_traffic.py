import argparse
from collections import Counter
import json
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument('directory', type=Path)
args = parser.parse_args()
root = args.directory
profiles = {'ai': '10.250.1.22', 'cn': '10.251.1.10', 'default': '198.18.97.2'}

def result(filename, cutfile, releasefile, stopfile, probefile):
    queries = [json.loads(line) for line in (root / filename).read_text().splitlines()]
    cut = float((root / cutfile).read_text().split()[1])
    released = float((root / releasefile).read_text().split()[0])
    stopped = float((root / stopfile).read_text().split()[-1])
    assert cut < released <= stopped
    probes = [line.split() for line in (root / probefile).read_text().splitlines()]
    expected = {(str(round), profile) for round in (1, 2) for profile in profiles}
    assert len(probes) == len(expected) == 6
    assert {(row[1], row[2]) for row in probes} == expected
    assert all(float(row[0]) < cut and row[4] == row[2] + '|' + profiles[row[2]] for row in probes)
    failed = [q for q in queries if not q['ok']]
    assert not failed, failed
    released_profiles = {q['profile'] for q in queries if q['type'] == 'intentional-drain'}
    assert released_profiles == profiles.keys()

    for profile, source in profiles.items():
        https = [q for q in queries if q['type'] == 'https' and q['profile'] == profile]
        assert all(q['exit'] == source for q in https), profile
        long = [q for q in https if q['mode'] == 'old' and q['end'] < released]
        assert len({q['port'] for q in long}) == 1, (profile, long)
        assert any(q['end'] < cut for q in long) and any(q['start'] > cut for q in long), profile
        for mode in ('new', 'old'):
            assert any(q['mode'] == mode and q['start'] > stopped for q in https), (profile, mode)
        assert any(q['mode'] == 'new' and cut < q['start'] < released for q in https), profile

    for floor, ceil in ((0, cut), (cut, released), (stopped, float('inf'))):
        modes = {(q['tcp'], q['cold']) for q in queries
                 if q['type'] == 'dns' and floor < q['start'] < ceil}
        assert modes == {(tcp, cold) for tcp in (True, False) for cold in (True, False)}, (floor, modes)
    print(filename, Counter(q['type'] for q in queries))

result('traffic-v4.jsonl','cut.log','release.log','retire.log','probes.log')
result('canonical-traffic.jsonl','canon-cut.log','canon-release.log','canon-retire.log','canon-probes.log')
