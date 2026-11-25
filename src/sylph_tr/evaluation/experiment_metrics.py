"""Optional sampled host RSS; never reports it as a guest hard-memory bound."""
from contextlib import contextmanager
import threading


@contextmanager
def sample_host_memory():
    report = {'peak_memory_bytes': None, 'peak_memory_method': 'unavailable',
              'sample_count': 0, 'guest_memory_included': False}
    try:
        import psutil
    except ImportError:
        yield report
        return
    stop = threading.Event()
    process = psutil.Process()
    report['peak_memory_method'] = 'sampled_host_process_and_visible_children_rss_20ms; excludes WSL guest; not a hard limit'
    report['sampler_version'] = psutil.__version__
    def sample():
        try:
            children = process.children(recursive=True)
        except psutil.Error:
            children = []
        rss = 0
        for item in [process, *children]:
            try:
                rss += item.memory_info().rss
            except psutil.Error:
                pass
        report['peak_memory_bytes'] = max(report['peak_memory_bytes'] or 0, rss)
        report['sample_count'] += 1
    def worker():
        while not stop.wait(.02):
            sample()
    sample()
    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    try:
        yield report
    finally:
        stop.set(); thread.join(timeout=2); sample()
