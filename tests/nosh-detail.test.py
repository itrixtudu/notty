#!/usr/bin/env python3
"""Verify trusted runtime selection and status-only output with synthetic data."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('nosh_detail', ROOT / 'scripts/nosh-detail.py')
detail = importlib.util.module_from_spec(spec)
spec.loader.exec_module(detail)


class DetailTests(unittest.TestCase):
    def record(self):
        return {'name':'project','serviceName':'project-services','workspace':'/tmp/project',
                'pairId':'pair-id','serviceId':'a' * 64}

    def status(self):
        return {'pairId':'pair-id','workspace':'/tmp/project','services':[
            {'service':'notty-mcp','pid':42,'startTime':'77','status':'running','bindHost':'0.0.0.0','port':'3000'}],
            'auth':{'initialized':True,'basic':{'enabled':True,'configured':True,'username':'notty'},
                    'oauthEnabled':True,'guardMtls':False,'spawnOtp':{'enabled':True,'availableCount':1}}}

    def test_status_allowlist_excludes_secrets_from_all_layers(self):
        data=self.status()
        data['NOTTY_BASIC_AUTH_PASSWORD']='synthetic-password'
        data['services'][0]['env']={'NOTTY_MCP_SPAWN_OTP':'synthetic-otp'}
        data['auth']['basic']['verifier']='synthetic-verifier'
        data['auth']['spawnOtp']['otps']=[{'value':'synthetic-secret'}]
        output=json.dumps(detail.public_status(data))
        self.assertNotIn('synthetic', output)
        self.assertNotIn('env', output)
        self.assertIn('availableCount', output)

    def test_registered_duplicates_and_empty_status_fail_closed(self):
        data=self.status()
        data['services']*=2
        with self.assertRaisesRegex(ValueError,'ambiguous'): detail.public_status(data)
        with self.assertRaisesRegex(ValueError,'empty'): detail.public_status({'services':[]})

    def test_service_status_uses_verified_container_id_and_checks_pair_identity(self):
        result=subprocess.CompletedProcess([],0,json.dumps(self.status()),'')
        with patch.object(detail.subprocess,'run',return_value=result) as run:
            actual=detail.service_status(self.record())
        self.assertEqual(run.call_args.args[0],['docker','exec','a'*64,'node','/app/scripts/auth-state-cli.mjs','status','--json'])
        self.assertEqual(actual['services'][0]['pid'],42)
        data=self.status(); data['pairId']='forged'
        with patch.object(detail.subprocess,'run',return_value=subprocess.CompletedProcess([],0,json.dumps(data),'')):
            with self.assertRaisesRegex(ValueError,'does not match'): detail.service_status(self.record())

    def test_main_preserves_selection_and_returns_stale_status_failure(self):
        with patch.object(detail,'load_runtime_pair',return_value=self.record()) as load, \
                patch.object(detail,'service_status',return_value=detail.public_status(self.status())), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(detail.main(['--workdir','/tmp/project','--name','project','--json']),0)
        self.assertEqual(load.call_args.args,(Path('/tmp/project'),'project'))
        self.assertEqual(json.loads(output.getvalue())['serviceContainer'],'project-services')
        stale=detail.public_status(self.status()); stale['services'][0]['status']='stale'
        with patch.object(detail,'load_runtime_pair',return_value=self.record()), \
                patch.object(detail,'service_status',return_value=stale), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(detail.main([]),1)

    def test_guard_lookup_only_follows_a_genuinely_absent_ordinary_pair(self):
        from nosh.runtime_pair import PairNotFoundError
        guarded=detail.public_status(self.status())
        guarded.update(container='project',serviceContainer='project-services',workspace='/tmp/project')
        with patch.object(detail,'load_runtime_pair',side_effect=PairNotFoundError('absent')), \
                patch.object(detail,'guard_status',return_value=guarded) as lookup, \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(detail.main(['--workdir','/tmp/project','--json']),0)
        lookup.assert_called_once_with(Path('/tmp/project'),None)
        with patch.object(detail,'load_runtime_pair',side_effect=ValueError('unsafe registry')), \
                patch.object(detail,'guard_status') as lookup:
            with self.assertRaisesRegex(ValueError,'unsafe registry'):
                detail.main(['--workdir','/tmp/project','--json'])
        lookup.assert_not_called()

    def test_guard_status_uses_trusted_cli_and_filters_returned_fields(self):
        data=self.status()
        data.update(container='project',serviceContainer='project-services',token='synthetic-secret')
        with patch('nosh.runtime_pair.guard_cli',return_value=['/trusted/bin/nosh-guard']), \
                patch.object(detail.subprocess,'run',return_value=subprocess.CompletedProcess([],0,json.dumps(data),'')) as run:
            status=detail.guard_status(Path('/tmp/project'),'project')
        self.assertEqual(run.call_args.args[0],['/trusted/bin/nosh-guard','pair','detail','--workdir','/tmp/project','--name','project'])
        self.assertNotIn('synthetic-secret',json.dumps(status))

    def test_render_escapes_control_characters(self):
        data=detail.public_status(self.status())
        data.update(container='project\x1b[2J\nforged',serviceContainer='services',workspace='/tmp/project\u202e')
        with contextlib.redirect_stdout(io.StringIO()) as output: detail.render(data)
        text=output.getvalue()
        self.assertNotIn('\x1b',text)
        self.assertNotIn('\u202e',text)
        self.assertIn('\\u001b',text)
        self.assertIn('\\nforged',text)
        self.assertIn('Credential values are not retained',text)

    def test_helper_failure_does_not_print_raw_stderr(self):
        with patch.object(detail.subprocess,'run',return_value=subprocess.CompletedProcess([],2,'','synthetic-password')):
            with self.assertRaisesRegex(ValueError,'could not report') as error:
                detail.service_status(self.record())
        self.assertNotIn('synthetic-password',str(error.exception))

    def test_cli_help_advertises_status_only(self):
        result=subprocess.run(['bash',str(ROOT/'scripts/nosh.sh'),'detail','--help'],capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('without credentials',result.stdout)


if __name__=='__main__': unittest.main()
