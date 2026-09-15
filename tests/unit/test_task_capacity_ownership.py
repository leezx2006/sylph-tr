"""Deterministic thread interleavings: only the executor owns capacity."""
from concurrent.futures import ThreadPoolExecutor, Future
import threading
import pytest
from sylph_tr.runtime.workflow.task_runtime import BoundedTaskExecutor,TaskQueueFullError


def available(executor):
    count=0
    while executor._slots.acquire(blocking=False):count+=1
    for _ in range(count):executor._slots.release()
    return count


def test_concurrent_cancel_releases_one_slot():
    e=BoundedTaskExecutor(max_workers=1,max_queue=1)
    started=threading.Event();release=threading.Event()
    def work(_):started.set();assert release.wait(5)
    first=e.submit('first',work);assert started.wait(2)
    queued=e.submit('queued',lambda _:None);original=queued.future.cancel;barrier=threading.Barrier(2)
    def concurrent_cancel():barrier.wait(2);return original()
    queued.future.cancel=concurrent_cancel
    try:
        with ThreadPoolExecutor(2) as pool:
            a=pool.submit(e.cancel,'queued');b=pool.submit(e.cancel,'queued');a.result(3);b.result(3)
        assert available(e)==1
        replacement=e.submit('replacement',lambda _:None)
        with pytest.raises(TaskQueueFullError):e.submit('overflow',lambda _:None)
    finally:
        queued.future.cancel=original;release.set();e.close()
    assert first.future.exception() is None
    assert available(e)==2


def test_shutdown_cancellation_releases_queued_capacity():
    e=BoundedTaskExecutor(max_workers=1,max_queue=1);started=threading.Event();queued_done=threading.Event()
    def work(cancel):started.set();assert queued_done.wait(3)
    e.submit('running',work);assert started.wait(2)
    queued=e.submit('queued',lambda _:pytest.fail('queued work must be cancelled'))
    queued.future.add_done_callback(lambda _:queued_done.set())
    e.close();e.close()
    assert queued.future.cancelled()
    assert available(e)==2
    assert e.stats()['tracked']==0


def test_completion_exception_and_submit_failure_restore_capacity(monkeypatch):
    e=BoundedTaskExecutor(max_workers=1,max_queue=0)
    try:
        c=e.submit('bad',lambda _:1/0)
        with pytest.raises(ZeroDivisionError):c.future.result(2)
        e.close()
        assert available(e)==1
    finally:e.close()
    e=BoundedTaskExecutor(max_workers=1,max_queue=0)
    try:
        def fail(*args):raise RuntimeError('submit failed')
        monkeypatch.setattr(e._executor,'submit',fail)
        with pytest.raises(RuntimeError,match='submit failed'):e.submit('bad',lambda _:None)
        assert available(e)==1 and not e.is_active('bad')
    finally:e.close()


def test_synchronous_completion_callback_and_repeated_cancel(monkeypatch):
    e=BoundedTaskExecutor(max_workers=1,max_queue=0)
    def synchronous(work):
        f=Future();f.set_running_or_notify_cancel();work();f.set_result(None);return f
    monkeypatch.setattr(e._executor,'submit',synchronous)
    try:
        for _ in range(2):
            c=e.submit('same',lambda _:None)
            assert c.future.done() and not e.is_active('same')
            assert e.cancel('same') is None and available(e)==1
    finally:e.close()


def test_cancel_before_future_assignment_is_honored(monkeypatch):
    e=BoundedTaskExecutor(max_workers=1,max_queue=0)
    entered=threading.Event();release=threading.Event();f=Future()
    def deferred(work):entered.set();assert release.wait(3);return f
    monkeypatch.setattr(e._executor,'submit',deferred)
    try:
        with ThreadPoolExecutor(1) as pool:
            call=pool.submit(e.submit,'late',lambda _:pytest.fail('must not run'))
            assert entered.wait(2)
            assert e.cancel('late')=='cancelling'
            assert available(e)==0
            release.set();control=call.result(3)
        assert control.future.cancelled() and available(e)==1
    finally:release.set();e.close()


@pytest.mark.parametrize('finish_before_cancel',[False,True])
def test_cancel_interleaves_with_started_and_completed_future(monkeypatch,finish_before_cancel):
    e=BoundedTaskExecutor(max_workers=1,max_queue=0);f=Future()
    monkeypatch.setattr(e._executor,'submit',lambda work:f)
    try:
        c=e.submit('task',lambda _:None)
        assert f.set_running_or_notify_cancel()
        c.started.set()
        if finish_before_cancel:
            f.set_result(None)
            assert e.cancel('task') is None
        else:
            assert e.cancel('task')=='cancelling' and available(e)==0
            assert c.cancel_event.is_set()
            f.set_result(None)
        assert available(e)==1 and e.stats()['tracked']==0
    finally:e.close()


def test_late_old_callback_cannot_remove_same_name_new_submission(monkeypatch):
    e=BoundedTaskExecutor(max_workers=1,max_queue=0);a=Future();b=Future();pending=iter([a,b])
    monkeypatch.setattr(e._executor,'submit',lambda work:next(pending))
    try:
        old=e.submit('same',lambda _:None);a.set_result(None)
        new=e.submit('same',lambda _:None)
        e._finish(old)
        assert e.is_active('same') and e._controls['same'] is new and available(e)==0
        b.set_result(None)
        assert available(e)==1
    finally:e.close()
