# SPDX-License-Identifier: Apache-2.0
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from cooler.runners import validate_policy, load_policy, arc_values, plan_helm, apply_arc, plan_forgejo_jobs
from cooler.forgejo_runners import (token_file_read, kjob_name, forgejo_job_manifest, dry_plan,
                                     reconcile, fetch_queue, registration_token, _get_json)

EXAMPLE=Path(__file__).parents[1]/'examples/runners.json'

class RunnerPolicyTests(unittest.TestCase):
    def setUp(self):
        self.obj=json.loads(EXAMPLE.read_text())
    def check_reject(self,mutator):
        obj=json.loads(json.dumps(self.obj));mutator(obj)
        with self.assertRaises((ValueError,TypeError)):validate_policy(obj)
    def test_examples_are_valid(self):
        pools,_=load_policy(EXAMPLE)
        self.assertEqual(len(pools),3)
        self.assertEqual({p.provider for p in pools},{'github','forgejo'})
    def test_missing_schema(self):self.check_reject(lambda x: x.update(schema=2))
    def test_negative_global(self):self.check_reject(lambda x: x.update(global_max_runners=-1))
    def test_excess_total(self):self.check_reject(lambda x: x.update(global_max_runners=1))
    def test_excess_cpu(self):self.check_reject(lambda x: x.update(global_cpu_millicores=100))
    def test_excess_memory(self):self.check_reject(lambda x: x.update(global_memory_mib=100))
    def test_duplicate_instance(self):self.check_reject(lambda x: x['instances'].append(x['instances'][0]))
    def test_unsafe_url_http(self):self.check_reject(lambda x: x['instances'][1].update(url='http://forgejo.example.org'))
    def test_unsafe_url_credentials(self):self.check_reject(lambda x: x['instances'][1].update(url='https://a:b@forgejo.example.org'))
    def test_unsafe_url_redirecting_hostname(self):self.check_reject(lambda x: x['instances'][0].update(url='https://github.com.evil.test'))
    def test_empty_repository(self):self.check_reject(lambda x: x['instances'][0]['repositories'][0].update(repo='..'))
    def test_unsafe_label(self):self.check_reject(lambda x: x['instances'][0]['repositories'][0]['classes'][0].update(label='; rm -rf /'))
    def test_bad_image_tag(self):self.check_reject(lambda x: x['instances'][1].update(runner_image='data.forgejo.org/runner:latest'))
    def test_negative_runners(self):self.check_reject(lambda x: x['instances'][1]['repositories'][0]['classes'][0].update(max_runners=-1))
    def test_forgejo_cannot_keep_idle(self):self.check_reject(lambda x: x['instances'][1]['repositories'][0]['classes'][0].update(min_runners=1))
    def test_untrusted_release_class(self):self.check_reject(lambda x: x['instances'][0]['repositories'][0]['classes'][0].update(trust='trusted-release'))
    def test_duplicate_namespace(self):self.check_reject(lambda x: x['instances'][2].update(namespace='cooler-forgejo-main'))
    def test_duplicate_label(self):
        def modify(x):x['instances'][0]['repositories'].append(x['instances'][0]['repositories'][0].copy())
        self.check_reject(modify)
    def test_invalid_cpu(self):self.check_reject(lambda x: x['instances'][0]['repositories'][0]['classes'][0].update(cpu='unlimited'))
    def test_invalid_memory(self):self.check_reject(lambda x: x['instances'][0]['repositories'][0]['classes'][0].update(memory='200MB'))
    def test_arc_is_not_privileged(self):
        pool=load_policy(EXAMPLE)[0][0];values=arc_values(pool)
        self.assertEqual(values['maxRunners'],2)
        self.assertFalse(values['template']['spec']['automountServiceAccountToken'])
        self.assertEqual(values['template']['spec']['containers'][0]['securityContext']['capabilities']['drop'],['ALL'])
        self.assertNotIn('dind',str(values).lower())
        argv=plan_helm(pool,file_path='/tmp/values.json')
        self.assertIn('--atomic',argv)
    def test_arc_preflight_gates(self):
        pool=load_policy(EXAMPLE)[0][0]
        with self.assertRaises(PermissionError):apply_arc(pool,approved=False)
        with patch('shutil.which',return_value='/usr/bin/tool'):
            with self.assertRaises(RuntimeError):
                apply_arc(pool,approved=True,execute=lambda a,**kw: SimpleNamespace(returncode=1))
    def test_arc_apply_with_mock(self):
        pool=load_policy(EXAMPLE)[0][0]
        calls=[]
        def mockrun(argv,**kw):calls.append(argv);return SimpleNamespace(returncode=0)
        with patch('shutil.which',return_value='/usr/bin/tool'):
            msg=apply_arc(pool,approved=True,execute=mockrun)
        self.assertEqual(len(calls),3)
        self.assertIn('--version',calls[-1]);self.assertIn('maxRunners=2',msg)

class ForgejoTests(unittest.TestCase):
    def setUp(self):self.pool=load_policy(EXAMPLE)[0][1]
    def test_queue_limits_and_labels(self):
        jobs=[{'id':1,'status':'waiting','runs_on':[self.pool.label]},
              {'id':2,'status':'waiting','runs_on':['other']},
              {'id':3,'status':'waiting','runs_on':[self.pool.label]},
              {'id':4,'status':'completed','runs_on':[self.pool.label]}]
        self.assertEqual([x['id'] for x in plan_forgejo_jobs(self.pool,jobs,0,1)],[1])
        self.assertEqual(plan_forgejo_jobs(self.pool,jobs,2,2),[])
    def test_bad_provider(self):
        with self.assertRaises(ValueError):plan_forgejo_jobs(load_policy(EXAMPLE)[0][0],[],0,1)
    def test_job_template_isolation(self):
        doc=forgejo_job_manifest(self.pool,145,'reg-token')
        spec=doc['spec']['template']['spec']
        self.assertFalse(spec['automountServiceAccountToken'])
        self.assertTrue(spec['containers'][0]['securityContext']['readOnlyRootFilesystem'])
        self.assertFalse(spec['containers'][0]['securityContext']['allowPrivilegeEscalation'])
        self.assertIn('--ephemeral',spec['containers'][0]['command'][2])
        self.assertIn('one-job',spec['containers'][0]['command'][2])
        self.assertRegex(doc['metadata']['name'],r'^cooler-fj-[a-f0-9]+-145$')
    def test_secret_permissions(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/'token';path.write_text('a'*40)
            path.chmod(0o600)
            self.assertEqual(token_file_read(path),'a'*40)
            path.chmod(0o644)
            with self.assertRaises(PermissionError):token_file_read(path)
            path.unlink();path.symlink_to('/etc/passwd')
            with self.assertRaises(PermissionError):token_file_read(path)
    def test_api_responses(self):
        get=lambda url,token: [{'id':1,'status':'waiting','runs_on':[self.pool.label]}]
        self.assertEqual(len(fetch_queue(self.pool,'abc',get=get)),1)
        with self.assertRaises(RuntimeError):fetch_queue(self.pool,'abc',get=lambda *_:{})
        self.assertEqual(registration_token(self.pool,'abc',get=lambda *_:{'token':'abc'}),'abc')
        with self.assertRaises(RuntimeError):registration_token(self.pool,'abc',get=lambda *_:{})
    def test_existing_job_deduplicates(self):
        def run(argv,inp=None):
            return json.dumps({'items':[{'metadata':{'labels':{'cooler.dev/instance':self.pool.instance,'cooler.dev/pool':self.pool.helm_release,'cooler.dev/job-id':'1'}},'status':{}}]})
        jobs=dry_plan(self.pool,'secret',get=lambda *_:[{'id':1,'status':'waiting','runs_on':[self.pool.label]},{'id':2,'status':'waiting','runs_on':[self.pool.label]}],run=run)
        self.assertEqual([j['id'] for j in jobs],[2])
    def test_reconcile_requires_approval(self):
        with self.assertRaises(PermissionError):reconcile(self.pool,'secret',approved=False)
    def test_reconcile_creates_scoped_secret_and_job(self):
        calls=[]
        def run(argv,inp=None):
            calls.append((argv,inp))
            if 'networkpolicy' in argv and '-o' in argv:
                return json.dumps({'spec':{'policyTypes':['Egress'],'egress':[{'to':[{'ipBlock':{'cidr':'203.0.113.1/32'}}]}]}})
            return json.dumps({'items':[]}) if 'jobs' in argv and '-o' in argv else ''
        def get(url,token):
            if url.endswith('registration-token'):return {'token':'temporary-token'}
            return [{'id':1,'status':'waiting','runs_on':[self.pool.label]}]
        out=reconcile(self.pool,'secret',approved=True,get=get,run=run)
        self.assertEqual(len(out),1)
        applied=[json.loads(inp) for args,inp in calls if inp]
        self.assertEqual([x['kind'] for x in applied],['Secret','Job'])
        self.assertNotIn('temporary-token',applied[-1].__repr__())
        self.assertNotIn('\"secret\"',json.dumps(applied[-1]))
        self.assertIn('registration-token',applied[0]['stringData'])
    def test_api_never_allows_http(self):
        with self.assertRaises(ValueError):_get_json('http://example.org','some-token')
