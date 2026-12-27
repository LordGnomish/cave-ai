"""Bind a source-only CycloneDX producer receipt to the exact committed public source.

This is a bounded structural/identity check, not full CycloneDX schema validation,
installed-dependency auditing, runtime/model provenance, or independent attestation.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tarfile

from check_repository import MAX_FILE, MAX_TOTAL, GuardError, check_dependency_policy, check_text, source_path

ARCHIVE = 'cave-ai-source.tar.gz'
COMMIT = 'source-commit.txt'
MANIFEST = 'source-manifest.json'
CONFIG = 'syft-source.json'
SBOM = 'source.cdx.json'
SOURCE_NAME = 'LordGnomish/cave-ai-source'
SYFT_VERSION = '1.58.0'
COMMIT_RE = re.compile(r'[0-9a-f]{40}\Z')
# Pinned Syft v1.58.0 default CycloneDX JSON version (versions.go blob 990eb698...).
SPEC_VERSIONS = {'1.7'}
# actions/attest pinned src/sbom.ts blob 6185a318…: CycloneDX classifier
# requires serialNumber; predicate type is version-independent. Match Syft's UUID URN.
SERIAL_RE = re.compile(r'urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z')
SBOM_PREDICATE = 'https://cyclonedx.org/bom'
COMPONENT_TYPES = {'application','framework','library','container','platform','operating-system','device','device-driver','firmware','file','machine-learning-model','data','cryptographic-asset'}
MAX_SBOM = 8 * MAX_FILE
MAX_MEMBERS = 4096


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise GuardError(reason)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_file(path: Path, limit: int) -> bytes:
    require(path.is_file() and not path.is_symlink() and path.resolve() == path, 'nonregular evidence file')
    require(path.stat().st_size <= limit, 'evidence size limit')
    with path.open('rb') as f:
        data=f.read(limit+1)
    require(len(data)<=limit, 'evidence size limit')
    return data


def read_json(path: Path, limit: int) -> dict:
    def pairs(xs):
        out={}
        for k,v in xs:
            require(k not in out, 'duplicate evidence JSON key')
            out[k]=v
        return out
    def no_constant(_):
        raise GuardError('nonfinite evidence JSON')
    def finite_float(value):
        number=float(value)
        require(math.isfinite(number),'nonfinite evidence JSON')
        return number
    obj=json.loads(read_file(path,limit).decode('utf-8'),object_pairs_hook=pairs,parse_constant=no_constant,parse_float=finite_float)
    require(type(obj) is dict,'evidence JSON object required')
    return obj


def write_json(path: Path, obj: dict) -> None:
    path.write_text(json.dumps(obj,sort_keys=True,indent=2,ensure_ascii=True)+'\n',encoding='utf-8')


def git(root: Path,*args: str) -> bytes:
    return subprocess.run(['git','-C',str(root),*args],check=True,capture_output=True,timeout=15).stdout


def tree_inventory(root: Path, commit: str) -> tuple[str,dict]:
    require(COMMIT_RE.fullmatch(commit) is not None, 'invalid expected commit')
    require(git(root,'rev-parse','HEAD').decode().strip()==commit,'checkout commit mismatch')
    tree=git(root,'rev-parse','HEAD^{tree}').decode().strip()
    require(COMMIT_RE.fullmatch(tree) is not None,'invalid checkout tree')
    records={}
    for item in git(root,'ls-tree','-r','-z','--full-tree',commit).split(b'\0'):
        if not item: continue
        meta,rawpath=item.split(b'\t',1)
        mode,kind,blob=meta.decode('ascii').split(' ')
        path=rawpath.decode('utf-8',errors='strict')
        source_path(path)
        require(mode in {'100644','100755'} and kind=='blob' and COMMIT_RE.fullmatch(blob) is not None,'nonregular source tree member')
        require(path not in records and len(records)<MAX_MEMBERS,'duplicate or oversized source inventory')
        records[path]={'mode':mode,'git_blob':blob}
    require(bool(records) and 'pyproject.toml' in records,'missing source inventory/dependency declaration')
    return tree,records


def archive_inventory(archive: Path, commit: str, expected: dict) -> tuple[dict,dict]:
    archive_digest=sha(read_file(archive,MAX_TOTAL+MAX_FILE))
    inventory={};payload={};dirs=set();total=0
    ancestors={'cave-ai'}
    for path in expected:
        for p in PurePosixPath('cave-ai',path).parents:
            if p.as_posix()!='.':ancestors.add(p.as_posix())
    with tarfile.open(archive,mode='r:gz') as tar:
        for member in tar:
            path=PurePosixPath(member.name)
            require(path.as_posix()==member.name and not path.is_absolute() and '..' not in path.parts,'noncanonical archive member')
            if member.isdir():
                require(member.name in ancestors and member.name not in dirs,'unexpected or duplicate archive directory')
                dirs.add(member.name);continue
            require(member.isfile() and path.parts[0]=='cave-ai' and len(path.parts)>1,'nonregular archive member')
            rel=PurePosixPath(*path.parts[1:]).as_posix()
            require(rel in expected and rel not in inventory,'unexpected or duplicate archive file')
            require(member.size<=MAX_FILE and total+member.size<=MAX_TOTAL,'source archive size limit')
            require(member.mode==(0o755 if expected[rel]['mode']=='100755' else 0o644),'archive mode mismatch')
            f=tar.extractfile(member);require(f is not None,'unreadable archive member')
            raw=f.read(MAX_FILE+1)
            require(len(raw)==member.size,'truncated archive member')
            blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
            require(blob==expected[rel]['git_blob'],'archive file differs from source tree')
            require(not check_text(rel,raw),'archive source guard finding')
            inventory[rel]={'path':rel,**expected[rel],'sha256':sha(raw),'bytes':len(raw)}
            payload[rel]=raw;total+=len(raw)
        require(tar.pax_headers.get('comment')==commit,'git archive source commit marker mismatch')
    require(set(inventory)==set(expected),'archive omits source tree members')
    check_dependency_policy(payload['pyproject.toml'])
    return {'sha256':archive_digest,'inventory':[inventory[p] for p in sorted(inventory)],'total_bytes':total},payload


def check_extracted(root: Path,payload:dict) -> None:
    require(root.is_dir() and root.resolve()==root,'invalid scan root')
    expected_dirs={root}
    for bit in payload:
        expected_dirs.update(x for x in (root/bit).parents if x==root or root in x.parents)
    seen=set()
    for path in root.rglob('*'):
        require(not path.is_symlink() and path.resolve()==path,'symlink in scan root')
        if path.is_dir():require(path in expected_dirs,'unexpected scan root directory');continue
        rel=path.relative_to(root).as_posix()
        require(rel in payload and rel not in seen and read_file(path,MAX_FILE)==payload[rel],'scan root differs from archive')
        seen.add(rel)
    require(seen==set(payload),'scan root omits archive members')


def core_identity(root:Path,evidence:Path,commit:str) -> tuple[dict,dict]:
    tree,expected=tree_inventory(root,commit)
    archive,payload=archive_inventory(evidence/ARCHIVE,commit,expected)
    marker=read_file(evidence/COMMIT,128)
    require(marker==f'{commit}\n'.encode(),'source commit marker mismatch')
    config=read_json(evidence/CONFIG,4096)
    require(config=={'source':{'name':SOURCE_NAME,'version':commit}},'SBOM source configuration mismatch')
    return {'manifest_version':1,'repository':'LordGnomish/cave-ai','source_commit':commit,'source_tree':tree,'scope':'committed-public-source-only','archive':{'file':ARCHIVE,'sha256':archive['sha256'],'total_bytes':archive['total_bytes']},'source_inventory':archive['inventory'],'source_commit_marker_sha256':sha(marker),'scanner_config_sha256':sha(read_file(evidence/CONFIG,4096)),'application_dependency_policy':{'declared_dependencies':[],'status':'zero_declared_application_dependencies','verified_from':'pyproject.toml and archived source guard','pyproject_sha256':sha(payload['pyproject.toml']),'runtime_sca':'not_applicable_to_declared_application_dependencies_only'}},payload


def prepare(root:Path,evidence:Path,commit:str) -> None:
    scan=evidence/'source'/'cave-ai'
    require(not (evidence/MANIFEST).exists() and not (evidence/CONFIG).exists() and not scan.exists(),'source evidence already exists')
    write_json(evidence/CONFIG,{'source':{'name':SOURCE_NAME,'version':commit}})
    core,payload=core_identity(root,evidence,commit)
    scan.mkdir(parents=True,exist_ok=False)
    for rel,raw in payload.items():
        dst=scan/rel;dst.parent.mkdir(parents=True,exist_ok=True);dst.write_bytes(raw)
    check_extracted(scan,payload)
    write_json(evidence/MANIFEST,core|{'phase':'prepared'})


def component_count(entries:list,depth:int=0) -> int:
    require(depth<=16 and len(entries)<=MAX_MEMBERS,'SBOM component bounds')
    n=0
    for obj in entries:
        require(type(obj) is dict and obj.get('type') in COMPONENT_TYPES and type(obj.get('name')) is str and bool(obj['name'].strip()),'malformed SBOM component')
        if 'version' in obj:require(type(obj['version']) is str and bool(obj['version'].strip()),'invalid SBOM component version')
        n+=1
        if 'components' in obj:
            require(type(obj['components']) is list,'invalid nested SBOM components')
            n+=component_count(obj['components'],depth+1)
        require(n<=MAX_MEMBERS,'SBOM component bounds')
    return n


def validate_sbom(sbom:dict,commit:str,zero_declared:bool) -> dict:
    require(sbom.get('bomFormat')=='CycloneDX','unexpected SBOM format')
    spec=sbom.get('specVersion')
    require(type(spec) is str and spec in SPEC_VERSIONS,'invalid CycloneDX specVersion')
    serial=sbom.get('serialNumber')
    require(type(serial) is str and SERIAL_RE.fullmatch(serial) is not None,'invalid CycloneDX serialNumber')
    require('spdxVersion' not in sbom and 'SPDXID' not in sbom,'ambiguous SBOM classification')
    require(type(sbom.get('version')) is int and sbom['version']>=1,'invalid CycloneDX BOM version')
    require('components' in sbom and type(sbom['components']) is list,'explicit SBOM components list required')
    metadata=sbom.get('metadata');require(type(metadata) is dict,'SBOM metadata required')
    source=metadata.get('component')
    require(type(source) is dict and source.get('type')=='file' and source.get('name')==SOURCE_NAME and source.get('version')==commit,'SBOM source identity mismatch')
    tools=metadata.get('tools');require(type(tools) is dict and type(tools.get('components')) is list,'SBOM producer metadata required')
    require(any(type(t) is dict and t.get('name')=='syft' and t.get('version') in {SYFT_VERSION,'v'+SYFT_VERSION} for t in tools['components']),'unexpected SBOM producer')
    count=component_count(sbom['components'])
    require(zero_declared,'nonzero/unverified application dependency scope requires reviewed SCA gate')
    return {'format':'CycloneDX','spec_version':spec,'serial_number':serial,'predicate_type':SBOM_PREDICATE,'component_count':count,'components_explicit':True,'empty_components_justified':count==0,'component_scope':'scanner source inventory only; component count is not runtime dependency coverage','producer':f'syft {SYFT_VERSION}','source_name':SOURCE_NAME,'source_version':commit}


def finalize(root:Path,evidence:Path,commit:str) -> None:
    core,payload=core_identity(root,evidence,commit)
    previously=read_json(evidence/MANIFEST,MAX_SBOM)
    require(previously==core|{'phase':'prepared'},'prepared producer manifest mismatch')
    check_extracted(evidence/'source'/'cave-ai',payload)
    sbom=read_json(evidence/SBOM,MAX_SBOM)
    marker=validate_sbom(sbom,commit,core['application_dependency_policy']['declared_dependencies']==[])
    marker['file']=SBOM;marker['sha256']=sha(read_file(evidence/SBOM,MAX_SBOM))
    write_json(evidence/MANIFEST,core|{'phase':'complete','sbom':marker})


def main():
    p=argparse.ArgumentParser();p.add_argument('action',choices=['prepare','finalize']);p.add_argument('root',type=Path);p.add_argument('evidence',type=Path);p.add_argument('commit');a=p.parse_args()
    try:
        root=a.root.resolve(strict=True);evidence=a.evidence.resolve(strict=True)
        if a.action=='prepare':prepare(root,evidence,a.commit)
        else:finalize(root,evidence,a.commit)
    except (OSError,ValueError,TypeError,KeyError,UnicodeError,tarfile.TarError,subprocess.SubprocessError,RecursionError) as e:
        # Never print raw source values or scanner input.
        print(f'Source evidence HOLD: {type(e).__name__}')
        raise SystemExit(1) from None
    print(f'Source-only evidence {a.action} succeeded; no runtime or model coverage claim.')

if __name__=='__main__':main()
