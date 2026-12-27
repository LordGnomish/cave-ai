"""Synthetic negative tests for source-only provenance; no model or external scanner."""
import gzip
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from source_evidence import (ARCHIVE, COMMIT, CONFIG, MANIFEST, SBOM, SOURCE_NAME, SYFT_VERSION,
    GuardError, prepare, finalize, validate_sbom, read_json)


def git(root,*args):
    return subprocess.run(['git','-C',str(root),*args],check=True,capture_output=True).stdout


def bom(commit,components=None):
    return {'bomFormat':'CycloneDX','specVersion':'1.7','version':1,'serialNumber':'urn:uuid:12345678-1234-4234-8234-123456789abc',
            'metadata':{'component':{'type':'file','name':SOURCE_NAME,'version':commit},
                        'tools':{'components':[{'type':'application','name':'syft','version':SYFT_VERSION}]}},
            'components':[] if components is None else components}


class SourceEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        top=Path(self.tmp.name).resolve();self.root=top/'checkout';self.root.mkdir();self.evidence=top/'evidence';self.evidence.mkdir()
        git(self.root,'init','-q');git(self.root,'config','user.email','fixture@example.invalid');git(self.root,'config','user.name','Synthetic fixture')
        (self.root/'pyproject.toml').write_text('[project]\nname="fixture"\nversion="1.0"\ndependencies=[]\n')
        (self.root/'cave_ai').mkdir();(self.root/'cave_ai'/'__init__.py').write_text('import math\n')
        (self.root/'README.md').write_text('Fictional source only.\n');self.commit_source()

    def commit_source(self):
        git(self.root,'add','-A');git(self.root,'commit','-qm','fictional fixture');self.commit=git(self.root,'rev-parse','HEAD').decode().strip()
        self.archive=self.evidence/ARCHIVE;self.archive.write_bytes(gzip.compress(git(self.root,'-c','tar.umask=0022','archive','--format=tar','--prefix=cave-ai/',self.commit),mtime=0))
        (self.evidence/COMMIT).write_text(self.commit+'\n')

    def prepare(self):prepare(self.root,self.evidence,self.commit)
    def sbom(self,value): (self.evidence/SBOM).write_text(json.dumps(value))
    def finalize(self):finalize(self.root,self.evidence,self.commit)
    def fail_finalize(self,value):
        self.prepare();self.sbom(value)
        with self.assertRaises((GuardError,ValueError,TypeError)):self.finalize()

    def test_explicit_zero_components_allowed_with_verified_source(self):
        self.prepare();self.sbom(bom(self.commit));self.finalize()
        m=read_json(self.evidence/MANIFEST,1_000_000);self.assertEqual(m['phase'],'complete');self.assertEqual(m['source_commit'],self.commit);self.assertEqual(m['application_dependency_policy']['declared_dependencies'],[]);self.assertEqual(m['sbom']['component_count'],0);self.assertIs(m['sbom']['empty_components_justified'],True);self.assertEqual(len(m['source_inventory']),3)

    def test_nonempty_source_catalog_is_not_runtime_dependency_count(self):
        self.prepare();self.sbom(bom(self.commit,[{'type':'file','name':'README.md'}]));self.finalize();m=read_json(self.evidence/MANIFEST,1_000_000);self.assertEqual(m['sbom']['component_count'],1);self.assertFalse(m['sbom']['empty_components_justified'])

    def test_components_missing(self):
        b=bom(self.commit);del b['components'];self.fail_finalize(b)
    def test_components_null(self):
        b=bom(self.commit);b['components']=None;self.fail_finalize(b)
    def test_components_wrong_type(self):
        b=bom(self.commit);b['components']={};self.fail_finalize(b)
    def test_component_invalid_shape(self):self.fail_finalize(bom(self.commit,[{'type':'file'}]))
    def test_component_invalid_nested(self):self.fail_finalize(bom(self.commit,[{'type':'file','name':'sample','components':None}]))
    def test_bom_format_missing(self):
        b=bom(self.commit);del b['bomFormat'];self.fail_finalize(b)
    def test_spec_version_bad_types_and_values(self):
        for val in (None,False,1.7,'',' ','nonsense','9.9','1.6'):
            with self.subTest(val=val):
                b=bom(self.commit);b['specVersion']=val
                with self.assertRaises(GuardError):validate_sbom(b,self.commit,True)
    def test_spec_version_missing(self):
        b=bom(self.commit);del b['specVersion'];self.fail_finalize(b)
    def test_serial_number_missing(self):
        b=bom(self.commit);del b['serialNumber'];self.fail_finalize(b)
    def test_serial_number_null(self):
        b=bom(self.commit);b['serialNumber']=None;self.fail_finalize(b)
    def test_serial_number_malformed(self):
        for val in (False,42,[],{},'', 'urn:uuid:', '12345678-1234-4234-8234-123456789abc', 'urn:uuid:12345678-1234-4234-8234-123456789abZ', 'urn:uuid:12345678-1234-4234-8234-123456789abc\n'):
            with self.subTest(val=val):
                b=bom(self.commit);b['serialNumber']=val
                with self.assertRaises(GuardError):validate_sbom(b,self.commit,True)
    def test_predicate_and_serial_bound(self):
        b=bom(self.commit);self.prepare();self.sbom(b);self.finalize();m=read_json(self.evidence/MANIFEST,1_000_000)
        self.assertEqual(m['sbom']['serial_number'],b['serialNumber']);self.assertEqual(m['sbom']['predicate_type'],'https://cyclonedx.org/bom')
    def test_ambiguous_spdx_cdx_rejected(self):
        b=bom(self.commit);b.update(spdxVersion='SPDX-2.3',SPDXID='SPDXRef-DOCUMENT');self.fail_finalize(b)
    def test_wrong_source_type(self):
        b=bom(self.commit);b['metadata']['component']['type']='application';self.fail_finalize(b)
    def test_bom_version_bool(self):
        b=bom(self.commit);b['version']=True;self.fail_finalize(b)
    def test_wrong_source(self): self.fail_finalize(bom('0'*40))
    def test_wrong_source_name(self):
        b=bom(self.commit);b['metadata']['component']['name']='other';self.fail_finalize(b)
    def test_wrong_producer(self):
        b=bom(self.commit);b['metadata']['tools']['components'][0]['version']='0.0';self.fail_finalize(b)
    def test_unjustified_zero(self):
        with self.assertRaises(GuardError):validate_sbom(bom(self.commit),self.commit,False)
    def test_application_dependency_declared_even_empty_sbom_denied(self):
        (self.root/'pyproject.toml').write_text('[project]\nname="fixture"\nversion="1.0"\ndependencies=["fixture-dependency"]\n');self.commit_source()
        with self.assertRaises(GuardError):self.prepare()
    def test_archive_omits_expected_component(self):
        tar=git(self.root,'-c','tar.umask=0022','archive','--format=tar','--prefix=cave-ai/',self.commit,'README.md','pyproject.toml');self.archive.write_bytes(gzip.compress(tar,mtime=0))
        with self.assertRaises(GuardError):self.prepare()
    def test_archive_wrong_commit(self):
        prev=self.archive.read_bytes();(self.root/'README.md').write_text('Changed fictional file.\n');self.commit_source();self.archive.write_bytes(prev)
        with self.assertRaises(GuardError):self.prepare()
    def test_marker_wrong_commit(self):
        (self.evidence/COMMIT).write_text('0'*40+'\n')
        with self.assertRaises(GuardError):self.prepare()
    def test_manifest_tamper_after_prepare(self):
        self.prepare();m=read_json(self.evidence/MANIFEST,1_000_000);m['source_inventory'].pop();(self.evidence/MANIFEST).write_text(json.dumps(m));self.sbom(bom(self.commit))
        with self.assertRaises(GuardError):self.finalize()
    def test_scan_root_tamper_after_prepare(self):
        self.prepare();(self.evidence/'source'/'cave-ai'/'README.md').write_text('Changed fictional source.\n');self.sbom(bom(self.commit))
        with self.assertRaises(GuardError):self.finalize()
    def test_extra_scan_file_after_prepare(self):
        self.prepare();(self.evidence/'source'/'cave-ai'/'extra.txt').write_text('Fictional file.\n');self.sbom(bom(self.commit))
        with self.assertRaises(GuardError):self.finalize()
    def test_scanner_config_tamper(self):
        self.prepare();(self.evidence/CONFIG).write_text('{"source":{"name":"other","version":"x"}}');self.sbom(bom(self.commit))
        with self.assertRaises(GuardError):self.finalize()
    def test_duplicate_json_key_rejected(self):
        self.prepare();(self.evidence/SBOM).write_text('{"components":[],"components":[]}')
        with self.assertRaises(GuardError):self.finalize()
    def test_nonfinite_json_tokens_rejected_even_in_uninspected_fields(self):
        self.prepare();d=bom(self.commit);d['metadata']['properties']=[{'name':'synthetic','value':1}]
        for token in ('NaN','Infinity','-Infinity','1e999','-1e999'):
            with self.subTest(token=token):
                raw=json.dumps(d).replace('"value": 1','"value": '+token)
                (self.evidence/SBOM).write_text(raw)
                with self.assertRaises(GuardError):self.finalize()
                self.assertEqual(read_json(self.evidence/MANIFEST,1_000_000)['phase'],'prepared')
    def test_finite_json_numbers_still_supported(self):
        p=self.evidence/'finite.json';p.write_text('{"ordinary":1.25,"small":-1e-10,"large":1e300}')
        self.assertEqual(read_json(p,4096),{'ordinary':1.25,'small':-1e-10,'large':1e300})
    def test_missing_sbom_file_denied(self):
        self.prepare()
        with self.assertRaises((GuardError,OSError)):self.finalize()

if __name__=='__main__':unittest.main()
