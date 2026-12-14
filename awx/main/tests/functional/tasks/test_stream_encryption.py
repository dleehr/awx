"""The encrypted worker result stream through AWX's real process phase.

Drives the real AWXReceptorJob / RunnerCallback machinery over a results stream sealed the
way the ansible-runner worker seals it (handshake line + armored AEAD chunks). Only receptor
(FakeReceptorWork) and the callback-receiver queue (RecordingDispatcher) are replaced,
matching the adoption test harness.

Covers:
- a sealed stream decrypts transparently: events dispatch, and the 'starting' env dump
  (the credential leak class this PoC exists to close) reaches AWX's callback and is
  persisted and masked the AWX way
- the sealed stream is opaque: none of the plaintext content is readable on the wire
- plaintext streams (older EEs) and worker 'unavailable' markers process normally with the
  setting enabled
- adoption without the staged private key fails loudly instead of silently dropping data
"""

import io
import json
import os
from unittest import mock

import pytest

import ansible_runner.interface
from ansible_runner.stream_crypto import (
    EncryptingWriter,
    build_worker_cipher,
    generate_ephemeral_keypair,
    read_key_file,
)

from awx.main.models import Job
from awx.main.tasks.receptor import (
    AWXReceptorJob,
    _AdoptionTask,
    _build_adoption_callback,
    reattach_to_work_unit,
)
from awx.main.tests.fake_receptor import (
    FakeReceptorWork,
    FakeWorkUnit,
    RecordingDispatcher,
    make_events,
)

UNIT = 'unit-1'


@pytest.fixture(autouse=True)
def encryption_env(settings, tmp_path):
    settings.AWX_ISOLATION_BASE_PATH = str(tmp_path)
    settings.AWX_RUNNER_STREAM_ENCRYPTION = True
    RecordingDispatcher.reset()
    # connections.close_all() would end the test's transaction; events go to the
    # recorder instead of Redis. callback.connections is patched too because,
    # unlike the adoption tests, these streams carry a 'starting' status.
    with (
        mock.patch('awx.main.tasks.receptor.connections'),
        mock.patch('awx.main.tasks.callback.connections'),
        mock.patch('awx.main.tasks.callback.CallbackQueueDispatcher', RecordingDispatcher),
        mock.patch('awx.main.tasks.jobs.ScheduleTaskManager'),
        mock.patch('awx.main.tasks.jobs.ScheduleWorkflowManager'),
        mock.patch('awx.main.models.unified_jobs.UnifiedJob.websocket_emit_status'),
    ):
        yield


@pytest.fixture
def running_job(me_inst):
    return Job.objects.create(controller_node=me_inst.hostname, execution_node='receptor-1', status='running', work_unit_id=UNIT)


class RawStreamUnit(FakeWorkUnit):
    """A unit whose results stream is pre-recorded bytes (sealed worker output)."""

    def __init__(self, raw, **kwargs):
        super().__init__(events=(), **kwargs)
        self.raw = raw

    def stream(self):
        return self.raw


def seal(plaintext, cipher, hello):
    """Model real worker output: the plaintext handshake line first, then the
    whole result stream sealed into armored chunks."""
    wire = io.BytesIO()
    wire.name = 'wire'  # stream_dir-style code touches stream.name
    wire.write(json.dumps({'stream_encryption': hello}).encode() + b'\n')
    writer = EncryptingWriter(wire, cipher)
    writer.write(plaintext)
    writer.flush()
    return wire.getvalue()


@pytest.mark.django_db
def test_encrypted_worker_stream_processes_through_awx(running_job, tmp_path):
    # What the original controller would have masked and left on the job row
    running_job.job_env = {'SOME_PASSWORD': '$encrypted$'}
    running_job.save()

    # 1. The controller keypair is generated in dispatcherd memory (what
    #    AWXReceptorJob._stage_stream_encryption_key does at transmit time)
    #    and passed to the transmit stage via kwargs
    pdd = tmp_path / 'pdd'
    pdd.mkdir()
    payload = io.BytesIO()
    payload.name = 'payload'
    private_key, controller_pub = generate_ephemeral_keypair()
    ansible_runner.interface.run(
        streamer='transmit', _output=payload,
        private_data_dir=str(pdd), playbook='debug.yml',
        ident=str(running_job.id), stream_encryption_private_key=private_key,
    )
    controller_pub_staged = read_key_file(os.path.join(str(pdd), '.stream_pubkey'))
    assert controller_pub_staged == controller_pub, 'transmit staged the controller public key'
    assert not os.path.exists(pdd / '.stream_privkey'), 'the private key never touches disk'

    # 2. A worker results stream sealed to that key, including the 'starting'
    #    status with the env dump -- the credential-bearing line that is the
    #    reason this PoC exists
    hello, cipher = build_worker_cipher(controller_pub)
    starting = {
        'status': 'starting',
        'runner_ident': 'fake',
        'command': ['ansible-playbook', 'debug.yml'],
        'env': {'MY_ENV_VAR': 'bogus', 'SOME_PASSWORD': 'sekrit'},
        'cwd': '/tmp',
    }
    plaintext = json.dumps(starting).encode() + b'\n' + FakeWorkUnit(make_events(10)).stream()
    raw = seal(plaintext, cipher, hello)

    # the handshake is the only readable line on the wire
    assert 'stream_encryption' in json.loads(raw.splitlines()[0])
    assert b'"status": "starting"' not in raw
    assert b'MY_ENV_VAR' not in raw
    assert b'"counter": 1' not in raw

    # 3. Process it through AWX's real process phase with the staged-key pdd.
    #    The 'starting' status handler normally persists job_args/job_cwd/job_env
    #    from the processor thread; against the test's wrapped sqlite
    #    transaction that write cannot succeed (production uses postgres), so
    #    record it instead -- which also asserts exactly what the decrypted
    #    stream delivered to the callback.
    updates = {}

    def recording_update_model(pk, **kwargs):
        updates.update(kwargs)
        return running_job

    work = FakeReceptorWork({UNIT: RawStreamUnit(raw)})
    callback = _build_adoption_callback(running_job, 0, [])
    callback.update_model = recording_update_model
    receptor_job = AWXReceptorJob(
        _AdoptionTask(running_job, callback, None),
        {'private_data_dir': str(pdd), 'ident': running_job.id, 'stream_encryption_private_key': private_key},
    )
    receptor_job.unit_id = UNIT
    res = receptor_job._process_phase(work)

    assert res.status == 'successful'
    assert RecordingDispatcher.counters() == list(range(1, 11))

    # 4. The decrypted 'starting' status reached the callback, persisted and
    #    masked the AWX way
    assert 'ansible-playbook' in json.loads(updates['job_args'])
    assert updates['job_cwd'] == '/tmp'
    job_env = updates['job_env']
    assert job_env.get('MY_ENV_VAR') == 'bogus'  # only reachable through decryption
    assert job_env.get('SOME_PASSWORD') == '$encrypted$'  # masked value wins over the wire value


@pytest.mark.django_db
def test_plaintext_stream_still_processes_with_setting_enabled(running_job):
    # An older execution environment (or a transmit that staged no key) yields a
    # plaintext stream; processor negotiation must be a transparent no-op.
    work = FakeReceptorWork({UNIT: FakeWorkUnit(make_events(10))})

    assert reattach_to_work_unit(running_job, work) is True

    running_job.refresh_from_db()
    assert running_job.status == 'successful'
    assert RecordingDispatcher.counters() == list(range(1, 11))


@pytest.mark.django_db
def test_unavailable_marker_stream_still_processes(running_job):
    # A new worker whose transmit staged no key announces 'unavailable' and
    # proceeds in plaintext; AWX processes it normally.
    marker = json.dumps({'stream_encryption': {'v': 1, 'status': 'unavailable', 'reason': 'no key staged'}}).encode() + b'\n'
    raw = marker + FakeWorkUnit(make_events(10)).stream()

    work = FakeReceptorWork({UNIT: RawStreamUnit(raw)})

    assert reattach_to_work_unit(running_job, work) is True

    running_job.refresh_from_db()
    assert running_job.status == 'successful'
    assert RecordingDispatcher.counters() == list(range(1, 11))


@pytest.mark.django_db
def test_adoption_without_staged_key_fails_loudly(running_job):
    # A controller restart gives adoption a fresh private data dir; the key the
    # original transmit staged is gone. The sealed stream is unreadable, and the
    # job must fail with an explanation -- never silently drop events.
    _, throwaway_pub = generate_ephemeral_keypair()
    hello, cipher = build_worker_cipher(throwaway_pub)
    raw = seal(FakeWorkUnit(make_events(10)).stream(), cipher, hello)

    work = FakeReceptorWork({UNIT: RawStreamUnit(raw)})

    assert reattach_to_work_unit(running_job, work) is True

    running_job.refresh_from_db()
    assert running_job.status == 'failed'
    explanation = '\n'.join([running_job.job_explanation or '', running_job.result_traceback or ''])
    assert 'no controller private key' in explanation
