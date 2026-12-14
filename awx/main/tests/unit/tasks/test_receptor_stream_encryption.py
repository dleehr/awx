"""AWX wiring for the runner stream-encryption PoC.

AWXReceptorJob._stage_stream_encryption_key generates the per-job ephemeral
controller keypair in dispatcherd memory when the AWX_RUNNER_STREAM_ENCRYPTION
setting is on, and hands the private half to the runner transmit/process
stages via runner params -- it is never written to disk. ansible-runner pops
the key before serializing kwargs, so it must never leak into the transmitted
payload, and the Worker (which may run an older runner inside an execution
environment) must never see it.
"""

from awx.main.tasks.receptor import AWXReceptorJob


class StubInstance:
    is_container_group_task = False
    execution_node = 'receptor-1'
    controller_node = 'other-node'
    id = 1234


class StubTask:
    def __init__(self, instance):
        self.instance = instance

    def build_execution_environment_params(self, instance, private_data_dir):
        return {}


def make_job(runner_params=None):
    return AWXReceptorJob(StubTask(StubInstance()), runner_params or {'private_data_dir': '/tmp/pdd'})


class TestStreamEncryptionParam:
    def test_key_staged_in_memory_when_setting_enabled(self, settings):
        settings.AWX_RUNNER_STREAM_ENCRYPTION = True
        job = make_job()
        job._stage_stream_encryption_key()
        key = job.runner_params.get('stream_encryption_private_key')
        assert isinstance(key, bytes) and len(key) == 32

    def test_no_key_when_setting_disabled(self, settings):
        settings.AWX_RUNNER_STREAM_ENCRYPTION = False
        job = make_job()
        job._stage_stream_encryption_key()
        assert 'stream_encryption_private_key' not in job.runner_params

    def test_no_key_when_setting_undefined(self, settings):
        # getattr fallback: older deployments without the setting stay plaintext
        del settings.AWX_RUNNER_STREAM_ENCRYPTION
        job = make_job()
        job._stage_stream_encryption_key()
        assert 'stream_encryption_private_key' not in job.runner_params

    def test_key_never_added_by_construction_alone(self, settings):
        # __init__ must not inject the key: adoption constructs an
        # AWXReceptorJob without a transmit phase and must fail loudly on a
        # sealed stream rather than decrypt with a wrong in-memory key
        settings.AWX_RUNNER_STREAM_ENCRYPTION = True
        job = make_job()
        assert 'stream_encryption_private_key' not in job.runner_params

    def test_other_params_untouched(self, settings):
        settings.AWX_RUNNER_STREAM_ENCRYPTION = True
        params = {'private_data_dir': '/tmp/pdd', 'playbook': 'debug.yml', 'ident': 42}
        job = make_job(dict(params))
        job._stage_stream_encryption_key()
        # the key is additive; everything the task built survives
        for key, value in params.items():
            assert job.runner_params[key] == value
        assert isinstance(job.runner_params['stream_encryption_private_key'], bytes)
