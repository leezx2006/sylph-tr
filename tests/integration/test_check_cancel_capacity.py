"""Ordinary check service uses the same real executor; no checker/model process."""
from concurrent.futures import ThreadPoolExecutor
import threading
import json
from integration.test_review_provider_boundary_recovery import host
from sylph_tr.runtime.storage.workflow_models import BenchmarkJob
from sylph_tr.runtime.workflow.task_runtime import BoundedTaskExecutor
from unit.test_task_capacity_ownership import available


def test_ordinary_check_concurrent_cancel_preserves_capacity_and_persistence(host,monkeypatch,tmp_path):
    runtime,http=host
    runtime._task_executor.close()
    executor=BoundedTaskExecutor(max_workers=1,max_queue=1)
    runtime._task_executor=executor
    started=threading.Event();release=threading.Event()
    def execute(job_id,cancel_event):
        runtime._update_job(job_id,state='running')
        started.set();assert release.wait(5)
        runtime._update_job(job_id,state='cancelled' if cancel_event.is_set() else 'succeeded')
    monkeypatch.setattr(runtime,'_execute_run',execute)
    def job(identity):
        return BenchmarkJob(job_id=identity,state='queued',created_at='test',updated_at='test',include_variants=False,timeout_seconds=10,jobs=1)
    runtime._queue_job(job('a'*16));assert started.wait(2)
    queued=job('b'*16);runtime._queue_job(queued)
    future=executor._controls['job:'+queued.job_id].future
    original=future.cancel;barrier=threading.Barrier(2)
    def both():barrier.wait(2);return original()
    future.cancel=both
    try:
        with ThreadPoolExecutor(2) as pool:
            a=pool.submit(runtime.cancel_job,queued.job_id);b=pool.submit(runtime.cancel_job,queued.job_id)
            assert a.result(3)[0].state=='cancelled'
            assert b.result(3)[0].state=='cancelled'
        assert available(executor)==1
        assert runtime.cancel_job(queued.job_id)[1] is True
        saved=json.loads((runtime.artifacts_root/queued.job_id/'job.json').read_text())
        assert saved['state']=='cancelled'
        assert not http.requests
    finally:
        future.cancel=original;release.set();executor.close()
    assert available(executor)==2
