#!/usr/bin/env bash
set -Eeuo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source_root="$here/sources"
mkdir -p "$source_root" "$here/results"
python -m unittest discover -s "$here/tests" -v |& tee "$here/results/STAGE75_SELFTEST.log"
# The repository and allowed tags are prespecified in PREDECLARED_CORPUS.json.
python - "$here/PREDECLARED_CORPUS.json" "$source_root" "$here/results" <<'PY'
import json,pathlib,subprocess,sys
protocol=json.loads(pathlib.Path(sys.argv[1]).read_text())
root=pathlib.Path(sys.argv[2]);result=pathlib.Path(sys.argv[3])
acq={}
for src in protocol['sources']:
    sid=src['id'];remote=src['repository'];refs=src['allowed_release_refs']
    resolved=[]
    for ref in refs:
        p=subprocess.run(['git','ls-remote','--heads',remote,'refs/heads/'+ref],text=True,capture_output=True)
        if p.returncode:raise RuntimeError('HOLD_GIT_REMOTE_UNAVAILABLE '+sid+' '+p.stderr[:400])
        rows=[x for x in p.stdout.splitlines() if x.strip()]
        if rows:resolved.append((ref,rows[0].split()[0]))
    if len(resolved)!=1:raise RuntimeError('HOLD_RELEASE_REF_AMBIGUOUS_OR_MISSING '+sid+' '+repr(resolved))
    ref,expected_commit=resolved[0];dest=root/sid
    if dest.exists():raise RuntimeError('HOLD_STALE_CHECKOUT '+str(dest))
    p=subprocess.run(['git','-c','advice.detachedHead=false','clone','--quiet','--depth','1','--single-branch','--branch',ref,remote,str(dest)],text=True,capture_output=True)
    if p.returncode:raise RuntimeError('HOLD_SOURCE_CLONE_FAILED '+sid+' '+p.stderr[-300:])
    commit=subprocess.check_output(['git','-C',str(dest),'rev-parse','HEAD'],text=True).strip()
    if commit!=expected_commit:raise RuntimeError('HOLD_MOVING_BRANCH_BETWEEN_RESOLVE_AND_CLONE '+sid)
    acq[sid]={'repository':remote,'branch':ref,'commit':commit}
(result/'STAGE75_ACQUISITION.json').write_text(json.dumps(acq,indent=2,sort_keys=True)+'\n')
print('STAGE75_BRANCH_COMMITS_RESOLVED_AND_FROZEN')
PY
python "$here/stage75_qualify.py" --source-root "$source_root" --output "$here/results" | tee "$here/results/STAGE75_RUN_LOG.txt"
sha256sum "$here/PREDECLARED_CORPUS.json" "$here/stage75_qualify.py" > "$here/results/STAGE75_PROGRAM_SHA256.txt"
