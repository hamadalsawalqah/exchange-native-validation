#!/usr/bin/env python3
"""Stage 72 frozen patch custody; line-ending conversion is recorded and checked.

The original Stage 71 patch bytes are never modified. Normalized LF bytes are
created as a *derived operational copy*, not a replacement frozen artifact.
"""
import argparse, hashlib, json, sys
from pathlib import Path

FROZEN_SHA = 'ffa37c8ad7efc40278d0149ed5f40388c2115427604cb29ee634d244886375cf'
LF_SHA = 'ecc371592b05c4eab887f613ae4ed0587757b7da6f94d108ff93471d03db0958'
SOURCE_CRLF_SHA = '6b81aff037258296d589e0b541e8e1f6a60857b2079766a1bbe3c47e7726b4db'

def sha(b): return hashlib.sha256(b).hexdigest()
def to_lf(b):
    x = b.replace(b'\r\n',b'\n')
    if b'\r' in x: raise ValueError('UNEXPECTED_LONE_CR')
    return x

def to_crlf(b): return to_lf(b).replace(b'\n',b'\r\n')

def source_lineage(path):
    b=Path(path).read_bytes()
    b_lf=to_lf(b)
    b_crlf=to_crlf(b)
    candidates=[('exact',b),('CRLF-normalized',b_crlf),('LF-normalized',b_lf)]
    match=next((name for name,bytes_ in candidates if sha(bytes_)==SOURCE_CRLF_SHA),None)
    if match is None:
        raise ValueError('SOURCE_CONTENT_NOT_EQUIVALENT_TO_STAGE71')
    return {'path':str(path),'on_disk_sha256':sha(b),
            'stage71_recorded_source_sha256':SOURCE_CRLF_SHA,
            'lineage_match':match,
            'newline_mode': 'CRLF' if b==b_crlf else 'LF' if b==b_lf else 'MIXED'}

def main():
    p=argparse.ArgumentParser()
    p.add_argument('command',choices=['selftest','prepare','source-check','image-check'])
    p.add_argument('--frozen');p.add_argument('--apply');p.add_argument('--reference');p.add_argument('--image');p.add_argument('--report')
    a=p.parse_args()
    if a.command in ('selftest','prepare'):
        path=Path(a.frozen or Path(__file__).with_name('STAGE71_CANDIDATE.patch'))
        b=path.read_bytes()
        if sha(b)!=FROZEN_SHA: raise ValueError('STAGE71_FROZEN_PATCH_SHA_MISMATCH')
        if b'\r\n' not in b or b!=to_crlf(b):raise ValueError('STAGE71_PATCH_NOT_ORIGINAL_CRLF')
        normalized=to_lf(b)
        if sha(normalized)!=LF_SHA:raise ValueError('DERIVED_LF_SHA_MISMATCH')
        report={'custody':'FROZEN_STAGE71_PATCH_UNCHANGED','original_sha256':sha(b),
                'original_byte_count':len(b), 'derived_lf_sha256':sha(normalized),
                'derived_lf_byte_count':len(normalized),
                'transformation':'CRLF_TO_LF_ONLY'}
        if a.command=='prepare':
            if not a.apply or not a.report:raise ValueError('MISSING_APPLY_OR_REPORT_PATH')
            Path(a.apply).write_bytes(normalized)
            Path(a.report).write_text(json.dumps(report,indent=2,sort_keys=True)+'\n',encoding='utf8')
        print('STAGE72_FROZEN_PATCH_CUSTODY_PASS',report['original_sha256'],report['derived_lf_sha256'])
    elif a.command=='source-check':
        if not a.reference or not a.report:raise ValueError('MISSING_REFERENCE_OR_REPORT')
        report={'source':source_lineage(a.reference)}
        Path(a.report).write_text(json.dumps(report,indent=2,sort_keys=True)+'\n',encoding='utf8')
        print('STAGE72_SOURCE_LINEAGE_EQUIVALENT_PASS',report['source']['newline_mode'])
    else:
        if not a.reference or not a.image or not a.report:raise ValueError('MISSING_REFERENCE_IMAGE_OR_REPORT')
        lhs=Path(a.reference).read_bytes();rhs=Path(a.image).read_bytes()
        source=source_lineage(a.reference)
        image=source_lineage(a.image)
        if to_lf(lhs)!=to_lf(rhs):raise ValueError('IMAGE_SOURCE_DIFFERS_FROM_FROZEN_V420')
        report={'source':source,'image':image,'exact_except_eol':True}
        Path(a.report).write_text(json.dumps(report,indent=2,sort_keys=True)+'\n',encoding='utf8')
        print('STAGE72_IMAGE_SOURCE_EQUIVALENCE_PASS')

if __name__=='__main__':
    try:main()
    except Exception as e:
        print('STAGE72_CUSTODY_HOLD',str(e),file=sys.stderr)
        sys.exit(2)
